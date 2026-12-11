use crate::error::{err, Result, MAX_EXPR_DEPTH, MAX_EXPR_LEN};

/// Expression language for the command bar, breakpoint conditions, and watches.
/// Bare numbers are hexadecimal, matching OllyDbg. `0n` forces decimal.
pub struct ExprEnv<'a> {
    pub lookup: &'a dyn Fn(&str) -> Option<u64>,
    pub mem: &'a dyn Fn(u64, usize) -> Option<Vec<u8>>,
}

pub fn eval(input: &str, env: &ExprEnv<'_>) -> Result<u64> {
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

    fn parse_or(&mut self) -> Result<u64> {
        self.bump()?;
        let mut v = self.parse_and()?;
        loop {
            self.skip();
            if self.eat("||") {
                let r = self.parse_and()?;
                v = if v != 0 || r != 0 { 1 } else { 0 };
            } else {
                break;
            }
        }
        self.drop_depth();
        Ok(v)
    }
    fn parse_and(&mut self) -> Result<u64> {
        let mut v = self.parse_bor()?;
        loop {
            self.skip();
            if self.eat("&&") {
                let r = self.parse_bor()?;
                v = if v != 0 && r != 0 { 1 } else { 0 };
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_bor(&mut self) -> Result<u64> {
        let mut v = self.parse_bxor()?;
        loop {
            self.skip();
            if self.starts("|") && !self.starts("||") {
                self.i += 1;
                v |= self.parse_bxor()?;
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_bxor(&mut self) -> Result<u64> {
        let mut v = self.parse_band()?;
        loop {
            self.skip();
            if self.eat("^") {
                v ^= self.parse_band()?;
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_band(&mut self) -> Result<u64> {
        let mut v = self.parse_eq()?;
        loop {
            self.skip();
            if self.starts("&") && !self.starts("&&") {
                self.i += 1;
                v &= self.parse_eq()?;
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_eq(&mut self) -> Result<u64> {
        let mut v = self.parse_rel()?;
        loop {
            self.skip();
            if self.eat("==") {
                v = if v == self.parse_rel()? { 1 } else { 0 };
            } else if self.eat("!=") {
                v = if v != self.parse_rel()? { 1 } else { 0 };
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_rel(&mut self) -> Result<u64> {
        let mut v = self.parse_shift()?;
        loop {
            self.skip();
            if self.eat("<=") {
                v = if v <= self.parse_shift()? { 1 } else { 0 };
            } else if self.eat(">=") {
                v = if v >= self.parse_shift()? { 1 } else { 0 };
            } else if self.eat("<") {
                v = if v < self.parse_shift()? { 1 } else { 0 };
            } else if self.eat(">") {
                v = if v > self.parse_shift()? { 1 } else { 0 };
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_shift(&mut self) -> Result<u64> {
        let mut v = self.parse_add()?;
        loop {
            self.skip();
            if self.eat("<<") {
                v = v.wrapping_shl(self.parse_add()? as u32);
            } else if self.eat(">>") {
                v = v.wrapping_shr(self.parse_add()? as u32);
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_add(&mut self) -> Result<u64> {
        let mut v = self.parse_mul()?;
        loop {
            self.skip();
            if self.eat("+") {
                v = v.wrapping_add(self.parse_mul()?);
            } else if self.eat("-") {
                v = v.wrapping_sub(self.parse_mul()?);
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_mul(&mut self) -> Result<u64> {
        let mut v = self.parse_unary()?;
        loop {
            self.skip();
            if self.eat("*") {
                v = v.wrapping_mul(self.parse_unary()?);
            } else if self.eat("/") {
                let r = self.parse_unary()?;
                if r == 0 {
                    return Err(err("division by zero"));
                }
                v /= r;
            } else if self.eat("%") {
                let r = self.parse_unary()?;
                if r == 0 {
                    return Err(err("division by zero"));
                }
                v %= r;
            } else {
                break;
            }
        }
        Ok(v)
    }
    fn parse_unary(&mut self) -> Result<u64> {
        self.skip();
        if self.eat("+") {
            return self.parse_unary();
        }
        if self.eat("-") {
            return Ok(self.parse_unary()?.wrapping_neg());
        }
        if self.eat("~") {
            return Ok(!self.parse_unary()?);
        }
        if self.eat("!") {
            return Ok(if self.parse_unary()? == 0 { 1 } else { 0 });
        }
        self.parse_primary()
    }
    fn parse_primary(&mut self) -> Result<u64> {
        self.skip();
        if self.eat("(") {
            let v = self.parse_or()?;
            self.skip();
            if !self.eat(")") {
                return Err(err("missing ')'"));
            }
            return Ok(v);
        }
        let width = if self.eat("byte") {
            Some(1)
        } else if self.eat("word") {
            Some(2)
        } else if self.eat("dword") {
            Some(4)
        } else if self.eat("qword") {
            Some(8)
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
            let n = width.unwrap_or(8);
            let bytes = (self.env.mem)(addr, n).ok_or_else(|| err(format!("cannot read {n} bytes at {addr:#x}")))?;
            if bytes.len() < n {
                return Err(err("short memory read"));
            }
            let mut buf = [0u8; 8];
            buf[..n].copy_from_slice(&bytes[..n]);
            return Ok(u64::from_le_bytes(buf));
        }
        if width.is_some() {
            return Err(err("size prefix needs a [memory] operand"));
        }
        self.parse_atom()
    }
    fn parse_atom(&mut self) -> Result<u64> {
        self.skip();
        let start = self.i;
        if self.eof() {
            return Err(err("unexpected end of expression"));
        }
        if self.src[self.i].is_ascii_digit()
            || (self.src[self.i] == b'0' && matches!(self.src.get(self.i + 1), Some(b'x' | b'n' | b'b')))
        {
            return self.parse_number();
        }
        if self.src[self.i].is_ascii_alphabetic() || self.src[self.i] == b'_' {
            self.i += 1;
            while matches!(self.src.get(self.i), Some(b) if b.is_ascii_alphanumeric() || *b == b'_' || *b == b'.')
            {
                self.i += 1;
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
            return (self.env.lookup)(name).ok_or_else(|| err(format!("unknown name {name}")));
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ev(s: &str) -> u64 {
        let env = ExprEnv {
            lookup: &|name| match name {
                "rax" => Some(0x10),
                "box" => Some(0x4000),
                _ => None,
            },
            mem: &|addr, n| {
                if addr == 0x4000 && n <= 8 {
                    let mut v = vec![0u8; n];
                    v[0] = 0x44;
                    v[1] = 0x33;
                    Some(v)
                } else {
                    None
                }
            },
        };
        eval(s, &env).unwrap()
    }

    #[test]
    fn hex_and_decimal() {
        assert_eq!(ev("10"), 0x10);
        assert_eq!(ev("0n10"), 10);
        assert_eq!(ev("0x10+1"), 0x11);
    }

    #[test]
    fn deref_and_compare() {
        assert_eq!(ev("dword [box]"), 0x3344);
        assert_eq!(ev("rax == 10"), 1);
        assert_eq!(ev("!(rax == 0)"), 1);
    }

    #[test]
    fn depth_is_rejected() {
        let env = ExprEnv {
            lookup: &|_| None,
            mem: &|_, _| None,
        };
        let s = format!("{}1{}", "(".repeat(80), ")".repeat(80));
        assert!(eval(&s, &env).is_err());
    }
}
