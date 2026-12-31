use crate::error::{err, Result, MAX_EXPR_DEPTH, MAX_EXPR_LEN};

/// Expression language for the command bar, breakpoint conditions, and watches.
/// Bare numbers are hexadecimal, matching OllyDbg. `0n` forces decimal.
///
/// Values are 64-bit. A typed prefix (`byte`, `sbyte`, `dword`, `sdword`, …)
/// sets the width and whether comparisons treat that value as signed. A
/// register name keeps its architectural width, so `eax` compares as 32 bits.
/// Memory reads use the same `[]` form as the unsigned prefixes.
pub struct ExprEnv<'a> {
    pub lookup: &'a dyn Fn(&str) -> Option<u64>,
    pub mem: &'a dyn Fn(u64, usize) -> Option<Vec<u8>>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Val {
    pub bits: u64,
    pub width: u8,
    pub signed: bool,
}

impl Val {
    fn plain(bits: u64) -> Self {
        Self {
            bits,
            width: 8,
            signed: false,
        }
    }

    fn flag(yes: bool) -> Self {
        Self {
            bits: u64::from(yes),
            width: 8,
            signed: false,
        }
    }
}

pub fn eval(input: &str, env: &ExprEnv<'_>) -> Result<u64> {
    Ok(eval_val(input, env)?.bits)
}

pub fn eval_val(input: &str, env: &ExprEnv<'_>) -> Result<Val> {
    if input.len() > MAX_EXPR_LEN {
        return Err(err("expression is too long"));
    }
    let mut p = Parser {
        src: input.as_bytes(),
        i: 0,
        env,
        depth: 0,
    };
    p.skip();
    if p.eof() {
        return Err(err("empty expression"));
    }
    let v = p.parse_or()?;
    p.skip();
    if !p.eof() {
        return Err(err(format!(
            "unexpected {:?} in expression",
            p.rest()
        )));
    }
    Ok(v)
}

/// Text for `eval` and watches. A negative signed value is shown with a minus.
pub fn show(v: Val) -> String {
    if v.signed && is_negative(v) {
        let signed = sign_extend(v.bits, v.width) as i64;
        if signed == i64::MIN {
            format!("-{:#x}", 1u64 << 63)
        } else {
            format!("-{:#x}", (-signed) as u64)
        }
    } else {
        format!("{:#x}", v.bits)
    }
}

fn mask(bits: u64, width: u8) -> u64 {
    match width {
        1 => bits & 0xff,
        2 => bits & 0xffff,
        4 => bits & 0xffff_ffff,
        _ => bits,
    }
}

fn sign_extend(bits: u64, width: u8) -> u64 {
    let bits = mask(bits, width);
    match width {
        1 => bits as u8 as i8 as i64 as u64,
        2 => bits as u16 as i16 as i64 as u64,
        4 => bits as u32 as i32 as i64 as u64,
        _ => bits,
    }
}

fn is_negative(v: Val) -> bool {
    let bits = mask(v.bits, v.width);
    match v.width {
        1 => bits & 0x80 != 0,
        2 => bits & 0x8000 != 0,
        4 => bits & 0x8000_0000 != 0,
        _ => bits & 0x8000_0000_0000_0000 != 0,
    }
}

fn coerce(bits: u64, width: u8, signed: bool) -> Val {
    let bits = if signed {
        sign_extend(bits, width)
    } else {
        mask(bits, width)
    };
    Val {
        bits,
        width,
        signed,
    }
}

fn name_width(name: &str) -> u8 {
    match name.to_ascii_lowercase().as_str() {
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" => 1,
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => 2,
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "eflags" | "fcw"
        | "fsw" | "ftw" => 4,
        _ => 8,
    }
}

fn compare(a: Val, b: Val) -> (u64, u64, bool) {
    let width = a.width.min(b.width).max(1);
    let signed = a.signed || b.signed;
    if signed {
        (
            sign_extend(a.bits, width),
            sign_extend(b.bits, width),
            true,
        )
    } else {
        (mask(a.bits, width), mask(b.bits, width), false)
    }
}

struct Parser<'a> {
    src: &'a [u8],
    i: usize,
    env: &'a ExprEnv<'a>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn eof(&self) -> bool {
        self.i >= self.src.len()
    }
    fn rest(&self) -> &str {
        std::str::from_utf8(&self.src[self.i..]).unwrap_or("?")
    }
    fn skip(&mut self) {
        while matches!(self.src.get(self.i), Some(b' ' | b'\t')) {
            self.i += 1;
        }
    }
    fn bump(&mut self) -> Result<u64> {
        self.depth += 1;
        if self.depth > MAX_EXPR_DEPTH {
            return Err(err("expression is nested too deeply"));
        }
        Ok(0)
    }
    fn drop_depth(&mut self) {
        self.depth -= 1;
    }
    fn starts(&self, s: &str) -> bool {
        self.src[self.i..].starts_with(s.as_bytes())
    }
    fn eat(&mut self, s: &str) -> bool {
        self.skip();
        if self.starts(s) {
            let next = self.src.get(self.i + s.len()).copied();
            if s.chars().all(|c| c.is_ascii_alphanumeric())
                && matches!(next, Some(b) if b.is_ascii_alphanumeric() || b == b'_')
            {
                return false;
            }
            self.i += s.len();
            true
        } else {
            false
        }
    }

    fn parse_or(&mut self) -> Result<Val> {
        self.bump()?;
        let mut v = self.parse_and()?;
        loop {
            self.skip();
            if self.eat("||") {
                let r = self.parse_and()?;
                v = Val::flag(v.bits != 0 || r.bits != 0);
            } else {
                break;
            }
        }
        self.drop_depth();
        Ok(v)
    }
    fn parse_and(&mut self) -> Result<Val> {
        let mut v = self.parse_bor()?;
        loop {
            self.skip();
            if self.eat("&&") {
                let r = self.parse_bor()?;
                v = Val::flag(v.bits != 0 && r.bits != 0);
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_bor(&mut self) -> Result<Val> {
        let mut v = self.parse_bxor()?;
        loop {
            self.skip();
            if self.starts("|") && !self.starts("||") {
                self.i += 1;
                v = Val::plain(v.bits | self.parse_bxor()?.bits);
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_bxor(&mut self) -> Result<Val> {
        let mut v = self.parse_band()?;
        loop {
            self.skip();
            if self.eat("^") {
                v = Val::plain(v.bits ^ self.parse_band()?.bits);
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_band(&mut self) -> Result<Val> {
        let mut v = self.parse_eq()?;
        loop {
            self.skip();
            if self.starts("&") && !self.starts("&&") {
                self.i += 1;
                v = Val::plain(v.bits & self.parse_eq()?.bits);
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_eq(&mut self) -> Result<Val> {
        let mut v = self.parse_rel()?;
        loop {
            self.skip();
            if self.eat("==") {
                let r = self.parse_rel()?;
                let (a, b, signed) = compare(v, r);
                v = Val::flag(if signed {
                    (a as i64) == (b as i64)
                } else {
                    a == b
                });
            } else if self.eat("!=") {
                let r = self.parse_rel()?;
                let (a, b, signed) = compare(v, r);
                v = Val::flag(if signed {
                    (a as i64) != (b as i64)
                } else {
                    a != b
                });
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_rel(&mut self) -> Result<Val> {
        let mut v = self.parse_shift()?;
        loop {
            self.skip();
            if self.eat("<=") {
                v = self.rel(v, |a, b, s| if s { (a as i64) <= (b as i64) } else { a <= b })?;
            } else if self.eat(">=") {
                v = self.rel(v, |a, b, s| if s { (a as i64) >= (b as i64) } else { a >= b })?;
            } else if self.eat("<") {
                v = self.rel(v, |a, b, s| if s { (a as i64) < (b as i64) } else { a < b })?;
            } else if self.eat(">") {
                v = self.rel(v, |a, b, s| if s { (a as i64) > (b as i64) } else { a > b })?;
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn rel(&mut self, left: Val, pred: impl Fn(u64, u64, bool) -> bool) -> Result<Val> {
        let right = self.parse_shift()?;
        let (a, b, signed) = compare(left, right);
        Ok(Val::flag(pred(a, b, signed)))
    }
    fn parse_shift(&mut self) -> Result<Val> {
        let mut v = self.parse_add()?;
        loop {
            self.skip();
            if self.eat("<<") {
                v = Val::plain(v.bits.wrapping_shl(self.parse_add()?.bits as u32));
            } else if self.eat(">>") {
                v = Val::plain(v.bits.wrapping_shr(self.parse_add()?.bits as u32));
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_add(&mut self) -> Result<Val> {
        let mut v = self.parse_mul()?;
        loop {
            self.skip();
            if self.eat("+") {
                v = Val::plain(v.bits.wrapping_add(self.parse_mul()?.bits));
            } else if self.eat("-") {
                v = Val::plain(v.bits.wrapping_sub(self.parse_mul()?.bits));
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_mul(&mut self) -> Result<Val> {
        let mut v = self.parse_unary()?;
        loop {
            self.skip();
            if self.eat("*") {
                v = Val::plain(v.bits.wrapping_mul(self.parse_unary()?.bits));
            } else if self.eat("/") {
                let r = self.parse_unary()?;
                v = Val::plain(div_bits(v, r, false)?);
            } else if self.eat("%") {
                let r = self.parse_unary()?;
                v = Val::plain(div_bits(v, r, true)?);
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_unary(&mut self) -> Result<Val> {
        self.skip();
        if self.eat("+") {
            return self.parse_unary();
        }
        if self.eat("-") {
            let v = self.parse_unary()?;
            let bits = v.bits.wrapping_neg();
            return Ok(Val {
                bits,
                width: v.width,
                signed: true,
            });
        }
        if self.eat("~") {
            return Ok(Val::plain(!self.parse_unary()?.bits));
        }
        if self.eat("!") {
            return Ok(Val::flag(self.parse_unary()?.bits == 0));
        }
        self.parse_primary()
    }
    fn parse_primary(&mut self) -> Result<Val> {
        self.skip();
        if self.eat("(") {
            let v = self.parse_or()?;
            self.skip();
            if !self.eat(")") {
                return Err(err("missing ')'"));
            }
            return Ok(v);
        }
        let typed = if self.eat("sbyte") {
            Some((1u8, true))
        } else if self.eat("sword") {
            Some((2, true))
        } else if self.eat("sdword") {
            Some((4, true))
        } else if self.eat("sqword") {
            Some((8, true))
        } else if self.eat("byte") {
            Some((1, false))
        } else if self.eat("word") {
            Some((2, false))
        } else if self.eat("dword") {
            Some((4, false))
        } else if self.eat("qword") {
            Some((8, false))
        } else {
            None
        };
        self.skip();
        if self.eat("[") {
            let addr = self.parse_or()?;
            self.skip();
            if !self.eat("]") {
                return Err(err("missing ']'"));
            }
            let (n, signed) = typed.unwrap_or((8, false));
            let n = n as usize;
            let bytes = (self.env.mem)(addr.bits, n)
                .ok_or_else(|| err(format!("cannot read {n} bytes at {:#x}", addr.bits)))?;
            if bytes.len() < n {
                return Err(err("short memory read"));
            }
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(&bytes[..n]);
            return Ok(coerce(u64::from_le_bytes(buf), n as u8, signed));
        }
        if let Some((width, signed)) = typed {
            let v = self.parse_unary()?;
            return Ok(coerce(v.bits, width, signed));
        }
        self.parse_atom()
    }
    fn parse_atom(&mut self) -> Result<Val> {
        self.skip();
        let start = self.i;
        if self.eof() {
            return Err(err("unexpected end of expression"));
        }
        if self.src[self.i].is_ascii_digit()
            || (self.src[self.i] == b'0' && matches!(self.src.get(self.i + 1), Some(b'x' | b'n' | b'b')))
        {
            return Ok(Val::plain(self.parse_number()?));
        }
        if self.src[self.i].is_ascii_alphabetic() || self.src[self.i] == b'_' {
            self.i += 1;
            while matches!(self.src.get(self.i), Some(b) if name_continue(*b)) {
                self.i += 1;
            }
            // `module!name`. `!=` stays a comparison, and a lone `!` stays logical not.
            if self.src.get(self.i) == Some(&b'!')
                && self.src.get(self.i + 1) != Some(&b'=')
                && matches!(self.src.get(self.i + 1), Some(b) if name_start(*b))
            {
                self.i += 1;
                self.i += 1;
                while matches!(self.src.get(self.i), Some(b) if name_continue(*b)) {
                    self.i += 1;
                }
            }
            // `file:line` is a source location. The line number is decimal.
            if self.src.get(self.i) == Some(&b':') {
                let mut j = self.i + 1;
                while matches!(self.src.get(j), Some(b) if b.is_ascii_digit()) {
                    j += 1;
                }
                if j > self.i + 1 {
                    self.i = j;
                }
            }
            let name = std::str::from_utf8(&self.src[start..self.i]).unwrap_or("");
            let bits = (self.env.lookup)(name).ok_or_else(|| err(format!("unknown name {name}")))?;
            let width = name_width(name);
            return Ok(Val {
                bits: mask(bits, width),
                width,
                signed: false,
            });
        }
        Err(err(format!("unexpected {:?}", self.rest())))
    }
    fn parse_number(&mut self) -> Result<u64> {
        let start = self.i;
        if self.starts("0x") || self.starts("0X") {
            self.i += 2;
            let s = self.take_digits(16)?;
            return u64::from_str_radix(s, 16).map_err(|_| err("bad hex number"));
        }
        if self.starts("0n") {
            self.i += 2;
            let s = self.take_digits(10)?;
            return u64::from_str_radix(s, 10).map_err(|_| err("bad decimal number"));
        }
        if self.starts("0b") {
            self.i += 2;
            let s = self.take_digits(2)?;
            return u64::from_str_radix(s, 2).map_err(|_| err("bad binary number"));
        }
        while matches!(self.src.get(self.i), Some(b) if b.is_ascii_hexdigit()) {
            self.i += 1;
        }
        let s = std::str::from_utf8(&self.src[start..self.i]).unwrap_or("");
        if s.is_empty() {
            return Err(err("expected a number"));
        }
        u64::from_str_radix(s, 16).map_err(|_| err("bad hex number"))
    }
    fn take_digits(&mut self, radix: u32) -> Result<&str> {
        let start = self.i;
        while self.i < self.src.len() && (self.src[self.i] as char).is_digit(radix) {
            self.i += 1;
        }
        if start == self.i {
            return Err(err("expected digits"));
        }
        Ok(std::str::from_utf8(&self.src[start..self.i]).unwrap_or(""))
    }
}

fn name_start(b: u8) -> bool {
    b.is_ascii_alphabetic() || b == b'_' || b == b'.'
}

fn name_continue(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'.'
}

fn div_bits(left: Val, right: Val, rem: bool) -> Result<u64> {
    if right.bits == 0 {
        return Err(err("division by zero"));
    }
    let signed = left.signed || right.signed;
    if signed {
        let a = left.bits as i64;
        let b = right.bits as i64;
        if b == -1 && a == i64::MIN {
            return Ok(if rem { 0 } else { a as u64 });
        }
        Ok(if rem { a.wrapping_rem(b) as u64 } else { a.wrapping_div(b) as u64 })
    } else if rem {
        Ok(left.bits % right.bits)
    } else {
        Ok(left.bits / right.bits)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(s: &str) -> u64 {
        let env = ExprEnv {
            lookup: &|name| match name {
                "rax" => Some(0x10),
                "eax" => Some(0xffff_ffff),
                "box" => Some(0x4000),
                "loop!main" => Some(0x401000),
                "libc.so.6!usleep" => Some(0x7f00),
                "loop.main" => Some(0x401000),
                _ => None,
            },
            mem: &|addr, n| {
                if addr == 0x4000 && n <= 8 {
                    let mut v = vec![0u8; n];
                    if n > 0 {
                        v[0] = 0xff;
                    }
                    if n > 1 {
                        v[1] = 0x33;
                    }
                    Some(v)
                } else {
                    None
                }
            },
        };
        eval(s, &env).unwrap()
    }

    fn shown(s: &str) -> String {
        let env = ExprEnv {
            lookup: &|name| match name {
                "eax" => Some(0xffff_ffff),
                "box" => Some(0x4000),
                _ => None,
            },
            mem: &|addr, n| {
                if addr == 0x4000 && n <= 8 {
                    let mut v = vec![0u8; n];
                    if n > 0 {
                        v[0] = 0xff;
                    }
                    Some(v)
                } else {
                    None
                }
            },
        };
        show(eval_val(s, &env).unwrap())
    }

    #[test]
    fn hex_and_decimal() {
        assert_eq!(ev("10"), 0x10);
        assert_eq!(ev("0n10"), 10);
        assert_eq!(ev("0x10+1"), 0x11);
    }

    #[test]
    fn deref_and_compare() {
        assert_eq!(ev("dword [box]"), 0x33ff);
        assert_eq!(ev("rax == 10"), 1);
        assert_eq!(ev("!(rax == 0)"), 1);
    }

    #[test]
    fn signed_memory_and_width() {
        assert_eq!(ev("byte [box]"), 0xff);
        assert_eq!(ev("sbyte [box]"), u64::MAX);
        assert_eq!(ev("sbyte [box] < 0"), 1);
        assert_eq!(ev("byte [box] < 0"), 0);
        assert_eq!(ev("eax == -1"), 1);
        assert_eq!(ev("sdword eax < 0"), 1);
        assert_eq!(ev("eax < 0"), 0);
        assert_eq!(shown("sbyte [box]"), "-0x1");
    }

    #[test]
    fn module_bang_name_is_one_token() {
        assert_eq!(ev("loop!main"), 0x401000);
        assert_eq!(ev("libc.so.6!usleep"), 0x7f00);
        assert_eq!(ev("loop.main"), 0x401000);
        assert_eq!(ev("loop!main+1"), 0x401001);
        assert_eq!(ev("rax != 11"), 1);
        assert_eq!(ev("rax != 10"), 0);
        assert_eq!(ev("!(rax == 0)"), 1);
    }

    #[test]
    fn depth_is_rejected() {
        let env = ExprEnv {
            lookup: &|_| None,
            mem: &|_, _| None,
        };
        assert!(eval(&format!("{}1{}", "(".repeat(80), ")".repeat(80)), &env).is_err());
    }
}
