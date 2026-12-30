//! One-line x86-64 assembler. It reads the Intel syntax the disassembler
//! prints and encodes with iced-x86, choosing among every 64-bit encoding
//! that library knows.

mod table;
#[cfg(test)]
mod tests;

use crate::error::{err, Result, MAX_EXPR_LEN};
use iced_x86::{Code, Encoder, EncodingKind, Instruction, Mnemonic, OpCodeOperandKind as K, OpKind, Register, RoundingControl};
use std::cell::RefCell;
use table::{decode, encode, is_rm, is_string_kind, lookup_reg, reg_at, same_class, set_string, vsib_class, Form, Slot, Table};

/// Looks up a symbol or label. Case is kept as typed.
pub type Resolver<'a> = &'a dyn Fn(&str) -> Option<u64>;

/// One instruction of Intel syntax at address `ip`.
pub fn assemble_line(text: &str, ip: u64) -> Result<Vec<u8>> {
    assemble_with(text, ip, &|_| None)
}

/// Like [`assemble_line`], and names in operands resolve through `resolve`.
pub fn assemble_with(text: &str, ip: u64, resolve: Resolver<'_>) -> Result<Vec<u8>> {
    let text = text.trim();
    if text.is_empty() {
        return Err(err("empty instruction"));
    }
    if text.len() > MAX_EXPR_LEN {
        return Err(err("instruction is too long"));
    }
    let ctx = Ctx { t: table::table(), ip, resolve };
    assemble(&ctx, text)
}

struct Ctx<'a> {
    t: &'static Table,
    ip: u64,
    resolve: Resolver<'a>,
}

impl Ctx<'_> {
    fn reg(&self, text: &str) -> Option<Register> {
        lookup_reg(&self.t.regs, text.trim())
    }
}

fn number(text: &str) -> Option<u64> {
    let text = text.to_ascii_lowercase();
    if text.is_empty() {
        return None;
    }
    let hex = |s: &str| if !s.is_empty() && s.bytes().all(|b| b.is_ascii_hexdigit()) { u64::from_str_radix(s, 16).ok() } else { None };
    if let Some(h) = text.strip_suffix('h').and_then(hex) {
        return Some(h);
    }
    if let Some(h) = text.strip_prefix("0x") {
        return hex(h);
    }
    if let Some(d) = text.strip_prefix("0n") {
        return if d.bytes().all(|b| b.is_ascii_digit()) { d.parse().ok() } else { None };
    }
    if text.bytes().all(|b| b.is_ascii_digit()) {
        return text.parse().ok();
    }
    hex(&text)
}

#[derive(Clone, Copy, Default)]
struct Val {
    v: i128,
    sym: bool,
}

fn is_name_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'@' | b'$' | b'?') || b >= 0x80
}

struct Expr<'c, 'a> {
    ctx: &'c Ctx<'a>,
    src: &'c str,
    i: usize,
    depth: usize,
}

fn eval(ctx: &Ctx<'_>, text: &str) -> Result<Val> {
    let text = text.trim();
    if text.is_empty() {
        return Err(err("missing value"));
    }
    if let Some(v) = atom(ctx, text) {
        return Ok(v);
    }
    let mut e = Expr { ctx, src: text, i: 0, depth: 0 };
    let v = e.sum()?;
    if e.peek().is_some() {
        return Err(err(format!("bad value {text}")));
    }
    Ok(v)
}

/// A whole token that is one number or one symbol.
fn atom(ctx: &Ctx<'_>, text: &str) -> Option<Val> {
    let first = *text.as_bytes().first()?;
    if first.is_ascii_digit() {
        return number(text).map(|v| Val { v: v as i128, sym: false });
    }
    if text == "$" {
        return Some(Val { v: ctx.ip as i128, sym: true });
    }
    if let Some(v) = (ctx.resolve)(text) {
        return Some(Val { v: v as i128, sym: true });
    }
    number(text).map(|v| Val { v: v as i128, sym: false })
}

impl Expr<'_, '_> {
    fn peek(&mut self) -> Option<u8> {
        let b = self.src.as_bytes();
        while self.i < b.len() && b[self.i].is_ascii_whitespace() {
            self.i += 1;
        }
        b.get(self.i).copied()
    }

    fn check(v: Val) -> Result<Val> {
        if v.v < i64::MIN as i128 || v.v > u64::MAX as i128 {
            return Err(err("value does not fit in 64 bits"));
        }
        Ok(v)
    }

    fn sum(&mut self) -> Result<Val> {
        let mut acc = self.product()?;
        while let Some(op @ (b'+' | b'-')) = self.peek() {
            self.i += 1;
            let r = self.product()?;
            acc = Self::check(Val { v: if op == b'+' { acc.v + r.v } else { acc.v - r.v }, sym: acc.sym || r.sym })?;
        }
        Ok(acc)
    }

    fn product(&mut self) -> Result<Val> {
        let mut acc = self.unary()?;
        while let Some(op @ (b'*' | b'/')) = self.peek() {
            self.i += 1;
            let r = self.unary()?;
            let v = if op == b'*' {
                acc.v.checked_mul(r.v).ok_or_else(|| err("value does not fit in 64 bits"))?
            } else if r.v == 0 {
                return Err(err("division by zero"));
            } else {
                acc.v / r.v
            };
            acc = Self::check(Val { v, sym: acc.sym || r.sym })?;
        }
        Ok(acc)
    }

    fn unary(&mut self) -> Result<Val> {
        self.depth += 1;
        if self.depth > 32 {
            return Err(err("expression is nested too deeply"));
        }
        let out = match self.peek() {
            Some(b'-') => {
                self.i += 1;
                let r = self.unary()?;
                Self::check(Val { v: -r.v, sym: r.sym })
            }
            Some(b'+') => {
                self.i += 1;
                self.unary()
            }
            Some(b'(') => {
                self.i += 1;
                let r = self.sum()?;
                if self.peek() != Some(b')') {
                    return Err(err("missing ')'"));
                }
                self.i += 1;
                Ok(r)
            }
            Some(q @ (b'"' | b'\'' | b'`')) => {
                let start = self.i + 1;
                let len = self.src[start..].find(q as char).ok_or_else(|| err("missing closing quote"))?;
                let name = &self.src[start..start + len];
                self.i = start + len + 1;
                (self.ctx.resolve)(name).map(|v| Val { v: v as i128, sym: true }).ok_or_else(|| err(format!("unknown symbol {name}")))
            }
            Some(c) if is_name_byte(c) => {
                let b = self.src.as_bytes();
                let start = self.i;
                while self.i < b.len() {
                    if is_name_byte(b[self.i]) {
                        self.i += 1;
                    } else if b[self.i] == b':' && !c.is_ascii_digit() && b.get(self.i + 1).is_some_and(|n| *n == b':' || n.is_ascii_digit()) {
                        // `ns::name` and `file.c:12`.
                        self.i += if b[self.i + 1] == b':' { 2 } else { 1 };
                    } else {
                        break;
                    }
                }
                let name = &self.src[start..self.i];
                atom(self.ctx, name).ok_or_else(|| {
                    if c.is_ascii_digit() { err(format!("bad immediate {name}")) } else { err(format!("unknown symbol {name}")) }
                })
            }
            _ => Err(err(format!("bad value {}", self.src))),
        };
        self.depth -= 1;
        out
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Reach {
    #[default]
    Auto,
    Rel,
    Abs,
}

#[derive(Clone, Copy, Default)]
struct Mem {
    size: Option<usize>,
    seg: Register,
    base: Register,
    index: Register,
    scale: u32,
    disp: Val,
    reach: Reach,
    bcst: Option<usize>,
}

#[derive(Clone, Copy)]
enum Op {
    Reg(Register),
    Mem(Mem),
    Imm(Val),
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
enum Dist {
    #[default]
    Auto,
    Short,
    Near,
}

#[derive(Default)]
struct Line {
    lock: bool,
    rep: bool,
    repne: bool,
    bnd: bool,
    notrack: bool,
    xacquire: bool,
    xrelease: bool,
    data: u8,
    addr32: bool,
    seg: Register,
    far: bool,
    abs: bool,
    dist: Dist,
    /// The target is written the way the formatter prints a near branch.
    printed_near: bool,
    mask: Register,
    zero: bool,
    rc: RoundingControl,
    sae: bool,
    ops: Vec<Op>,
}

fn size_word(w: &str) -> Option<usize> {
    Some(match w {
        "byte" => 1,
        "word" => 2,
        "dword" => 4,
        "fword" => 6,
        "qword" | "mmword" => 8,
        "tbyte" | "tword" => 10,
        "fpuenv14" => 14,
        "xmmword" | "oword" | "dqword" => 16,
        "fpuenv28" => 28,
        "ymmword" | "yword" | "qqword" => 32,
        "mem384" => 48,
        "zmmword" | "zword" | "dqqword" => 64,
        "fpustate94" => 94,
        "fpustate108" => 108,
        _ => return None,
    })
}

fn split_word(text: &str) -> (&str, &str) {
    let text = text.trim();
    match text.split_once(char::is_whitespace) {
        Some((a, b)) => (a, b.trim()),
        None => (text, ""),
    }
}

fn split_commas(text: &str) -> Vec<&str> {
    let mut out = Vec::new();
    let (mut depth, mut start, mut quote) = (0i32, 0, None);
    for (i, c) in text.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'' | '`') => quote = Some(c),
            (None, '(' | '[') => depth += 1,
            (None, ')' | ']') => depth -= 1,
            (None, ',') if depth <= 0 => {
                out.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    out.push(text[start..].trim());
    out
}

/// Removes trailing `{...}` decorators.
fn decorators<'t>(line: &mut Line, ctx: &Ctx<'_>, mut text: &'t str) -> Result<(&'t str, Option<usize>)> {
    let mut bcst = None;
    while let Some(body) = text.strip_suffix('}') {
        let open = body.rfind('{').ok_or_else(|| err("unbalanced '}'"))?;
        let d = body[open + 1..].trim().to_ascii_lowercase();
        match d.as_str() {
            "z" => line.zero = true,
            "sae" => line.sae = true,
            "rn-sae" | "rne-sae" => line.rc = RoundingControl::RoundToNearest,
            "rd-sae" => line.rc = RoundingControl::RoundDown,
            "ru-sae" => line.rc = RoundingControl::RoundUp,
            "rz-sae" => line.rc = RoundingControl::RoundTowardZero,
            "bcst" => bcst = Some(0),
            _ => {
                if let Some(n) = d.strip_prefix("1to").and_then(|n| n.parse::<usize>().ok()).filter(|n| *n > 0) {
                    bcst = Some(n);
                } else if let Some(k) = ctx.reg(&d).filter(|r| r.is_k()) {
                    if k == Register::K0 {
                        return Err(err("k0 cannot be a write mask"));
                    }
                    line.mask = k;
                } else {
                    return Err(err(format!("unknown decorator {{{d}}}")));
                }
            }
        }
        text = body[..open].trim_end();
    }
    Ok((text, bcst))
}

fn parse_op(ctx: &Ctx<'_>, line: &mut Line, text: &str) -> Result<Option<Op>> {
    if text.is_empty() {
        return Err(err("missing operand"));
    }
    if let Some(r) = ctx.reg(text) {
        return Ok(Some(Op::Reg(r)));
    }
    // A demangled name may hold brackets or commas of its own.
    if !text.as_bytes()[0].is_ascii_digit() && !text.starts_with('[') && !text.ends_with('}') {
        if let Some(v) = (ctx.resolve)(text) {
            return Ok(Some(Op::Imm(Val { v: v as i128, sym: true })));
        }
    }
    let (mut text, bcst) = decorators(line, ctx, text)?;
    if text.is_empty() {
        return if bcst.is_some() { Err(err("broadcast needs a memory operand")) } else { Ok(None) };
    }
    let mut size = None;
    let mut sized = false;
    loop {
        let (w, rest) = split_word(text);
        if rest.is_empty() {
            break;
        }
        match w.to_ascii_lowercase().as_str() {
            "short" => line.dist = Dist::Short,
            "near" => line.dist = Dist::Near,
            "far" => line.far = true,
            "ptr" => sized = true,
            "offset" => {}
            w => match size_word(w) {
                Some(n) if !sized => {
                    size = Some(n);
                    sized = true;
                }
                _ => break,
            },
        }
        text = rest;
    }
    if text.contains('[') && (sized || text.ends_with(']') || ctx_has_seg(ctx, text)) {
        let mut m = parse_mem(ctx, text)?;
        m.size = size;
        m.bcst = bcst;
        return Ok(Some(Op::Mem(m)));
    }
    if bcst.is_some() {
        return Err(err("broadcast needs a memory operand"));
    }
    if sized {
        // `qword sym` is the MASM way to write `[sym]`.
        let disp = eval(ctx, text)?;
        if !disp.sym {
            return Err(err(format!("memory operand {text} needs brackets")));
        }
        return Ok(Some(Op::Mem(Mem { size, scale: 1, disp, ..Mem::default() })));
    }
    if let Some(r) = ctx.reg(text) {
        return Ok(Some(Op::Reg(r)));
    }
    let b = text.as_bytes();
    if line.dist == Dist::Auto && (16..=17).contains(&b.len()) && b[b.len() - 1] == b'h' && b[0] == b'0' {
        line.printed_near = true;
    }
    Ok(Some(Op::Imm(eval(ctx, text)?)))
}

fn ctx_has_seg(ctx: &Ctx<'_>, text: &str) -> bool {
    text.split_once(':').and_then(|(s, _)| ctx.reg(s)).is_some_and(|r| r.is_segment_register())
}

fn take_seg<'t>(ctx: &Ctx<'_>, m: &mut Mem, text: &'t str) -> Result<&'t str> {
    if let Some((s, rest)) = text.split_once(':') {
        if let Some(r) = ctx.reg(s).filter(|r| r.is_segment_register()) {
            if m.seg != Register::None {
                return Err(err("only one segment override"));
            }
            m.seg = r;
            return Ok(rest.trim());
        }
    }
    Ok(text)
}

fn parse_mem(ctx: &Ctx<'_>, text: &str) -> Result<Mem> {
    let mut m = Mem { scale: 1, ..Mem::default() };
    let text = take_seg(ctx, &mut m, text)?;
    let mut inner = text
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| err(format!("bad memory operand {text}")))?
        .trim();
    inner = take_seg(ctx, &mut m, inner)?;
    let (w, rest) = split_word(inner);
    if !rest.is_empty() {
        match w.to_ascii_lowercase().as_str() {
            "rel" => (m.reach, inner) = (Reach::Rel, rest),
            "abs" => (m.reach, inner) = (Reach::Abs, rest),
            _ => {}
        }
    }
    if inner.is_empty() {
        return Err(err("empty memory operand"));
    }
    if !inner.as_bytes()[0].is_ascii_digit() && ctx.reg(inner).is_none() {
        if let Some(v) = (ctx.resolve)(inner) {
            m.disp = Val { v: v as i128, sym: true };
            return Ok(m);
        }
    }

    // Split on top-level + and -.
    let mut terms: Vec<(bool, &str)> = Vec::new();
    let (mut depth, mut start, mut neg, mut quote) = (0i32, 0usize, false, None);
    for (i, c) in inner.char_indices() {
        match (quote, c) {
            (Some(q), c) if c == q => quote = None,
            (Some(_), _) => {}
            (None, '"' | '\'' | '`') => quote = Some(c),
            (None, '(') => depth += 1,
            (None, ')') => depth -= 1,
            (None, '+' | '-') if depth == 0 => {
                let term = inner[start..i].trim();
                if term.is_empty() && start != 0 {
                    return Err(err(format!("bad memory operand [{inner}]")));
                }
                if !term.is_empty() {
                    terms.push((neg, term));
                }
                neg = c == '-';
                start = i + 1;
            }
            _ => {}
        }
    }
    let last = inner[start..].trim();
    if last.is_empty() {
        return Err(err(format!("bad memory operand [{inner}]")));
    }
    terms.push((neg, last));

    let mut plain: Vec<Register> = Vec::new();
    for (neg, term) in terms {
        if let Some(r) = ctx.reg(term) {
            if neg {
                return Err(err("a register cannot be subtracted"));
            }
            plain.push(r);
            continue;
        }
        if let Some((a, b)) = term.split_once('*') {
            let pair = match (ctx.reg(a), ctx.reg(b)) {
                (Some(r), None) => Some((r, b)),
                (None, Some(r)) => Some((r, a)),
                _ => None,
            };
            if let Some((r, s)) = pair {
                if neg {
                    return Err(err("a register cannot be subtracted"));
                }
                if m.index != Register::None {
                    return Err(err("only one index register"));
                }
                let scale = eval(ctx, s)?.v;
                if !matches!(scale, 1 | 2 | 4 | 8) {
                    return Err(err("scale must be 1, 2, 4, or 8"));
                }
                m.index = r;
                m.scale = scale as u32;
                continue;
            }
        }
        let v = eval(ctx, term)?;
        m.disp.v += if neg { -v.v } else { v.v };
        m.disp.sym |= v.sym;
    }
    for r in plain {
        if r.is_vector_register() || r == Register::AL {
            if m.index != Register::None {
                return Err(err("only one index register"));
            }
            m.index = r;
        } else if m.base == Register::None {
            m.base = r;
        } else if m.index == Register::None {
            m.index = r;
        } else {
            return Err(err("too many registers in memory operand"));
        }
    }
    let is_sp = |r: Register| r == Register::RSP || r == Register::ESP;
    if is_sp(m.index) {
        if m.scale == 1 && m.base != Register::None && !is_sp(m.base) && !m.base.is_ip() {
            std::mem::swap(&mut m.base, &mut m.index);
        } else {
            return Err(err("rsp cannot be an index"));
        }
    }
    if m.base != Register::None && !(m.base.is_gpr64() || m.base.is_gpr32() || m.base.is_ip()) {
        return Err(err("address registers must be 32-bit or 64-bit"));
    }
    if m.index != Register::None && !(m.index.is_gpr64() || m.index.is_gpr32() || m.index.is_vector_register() || m.index == Register::AL) {
        return Err(err("address registers must be 32-bit or 64-bit"));
    }
    if m.base.is_ip() && m.index != Register::None {
        return Err(err("rip memory cannot have an index"));
    }
    if m.index.is_gpr() && m.index != Register::AL && m.base.is_gpr() && m.base.size() != m.index.size() {
        return Err(err("base and index registers must be the same size"));
    }
    if m.reach != Reach::Auto && (m.base != Register::None || m.index != Register::None) {
        return Err(err("rel and abs apply to a plain address"));
    }
    Ok(m)
}

fn canonical(t: &Table, name: &str) -> String {
    if t.by_name.contains_key(name) {
        return name.into();
    }
    let fixed = match name {
        "retn" | "retq" => "ret",
        "sal" => "shl",
        "wait" => "fwait",
        "pushf" => "pushfq",
        "popf" => "popfq",
        "xlatb" => "xlat",
        "retf" => "ret far",
        "retfq" => "ret far",
        "lret" => "ret far",
        "movabs" => "mov",
        "icebp" => "int1",
        _ => "",
    };
    if !fixed.is_empty() {
        return fixed.into();
    }
    for prefix in ["cmov", "set", "loop", "j"] {
        let Some(cc) = name.strip_prefix(prefix) else { continue };
        let cc = match cc {
            "c" | "nae" => "b",
            "nc" | "nb" => "ae",
            "z" => "e",
            "nz" => "ne",
            "na" => "be",
            "nbe" => "a",
            "pe" => "p",
            "po" => "np",
            "nge" => "l",
            "nl" => "ge",
            "ng" => "le",
            "nle" => "g",
            _ => continue,
        };
        return format!("{prefix}{cc}");
    }
    name.into()
}

fn assemble(ctx: &Ctx<'_>, text: &str) -> Result<Vec<u8>> {
    let mut line = Line::default();
    let mut rest = text;
    let word = loop {
        let (w, r) = split_word(rest);
        let w = w.to_ascii_lowercase();
        rest = r;
        match w.as_str() {
            "lock" => line.lock = true,
            "rep" | "repe" | "repz" => line.rep = true,
            "repne" | "repnz" => line.repne = true,
            "bnd" => line.bnd = true,
            "notrack" => line.notrack = true,
            "xacquire" => line.xacquire = true,
            "xrelease" => line.xrelease = true,
            "data16" | "o16" => line.data = 16,
            "data64" | "o64" => line.data = 64,
            "addr32" | "a32" => line.addr32 = true,
            "hint-taken" => line.seg = Register::DS,
            "hint-not-taken" => line.seg = Register::CS,
            _ => match ctx.reg(&w) {
                Some(s) if s.is_segment_register() => line.seg = s,
                _ => break w,
            },
        }
        if rest.is_empty() {
            return Err(err(format!("{w} needs an instruction")));
        }
    };

    let width = match word.as_str() {
        "db" => 1,
        "dw" => 2,
        "dd" => 4,
        "dq" => 8,
        _ => 0,
    };
    if width > 0 {
        return data(ctx, &word, width, rest);
    }

    line.abs = word == "movabs";
    if word == "retfq" {
        line.data = 64;
    }
    let mut name = canonical(ctx.t, &word);
    let (next, after) = split_word(rest);
    if next.eq_ignore_ascii_case("far") {
        let joined = format!("{name} far");
        if ctx.t.by_name.contains_key(&joined) {
            name = joined;
            rest = after;
        } else {
            line.far = true;
            rest = after;
        }
    }
    if name == "int" && eval(ctx, rest).is_ok_and(|v| v.v == 3) {
        name = "int3".into();
        rest = "";
    }
    let Some(ids) = ctx.t.by_name.get(&name) else {
        return Err(err(format!("unknown instruction {word}")));
    };

    if !rest.is_empty() {
        let whole = if rest.contains(',') && !rest.contains('[') { (ctx.resolve)(rest) } else { None };
        if let Some(v) = whole {
            line.ops.push(Op::Imm(Val { v: v as i128, sym: true }));
        } else {
            for part in split_commas(rest) {
                if let Some(op) = parse_op(ctx, &mut line, part)? {
                    line.ops.push(op);
                }
            }
        }
    }
    if line.far && !name.ends_with(" far") {
        let joined = format!("{name} far");
        if let Some(ids) = ctx.t.by_name.get(&joined) {
            return choose(ctx, &line, &joined, ids);
        }
    }
    choose(ctx, &line, &name, ids)
}

fn data(ctx: &Ctx<'_>, word: &str, width: usize, rest: &str) -> Result<Vec<u8>> {
    if rest.is_empty() {
        return Err(err(format!("{word} needs a value")));
    }
    let mut out = Vec::new();
    for part in split_commas(rest) {
        let v = eval(ctx, part)?.v;
        let bits = fit(v, width as u32 * 8).ok_or_else(|| err(format!("{part} does not fit in {word}")))?;
        out.extend_from_slice(&bits.to_le_bytes()[..width]);
    }
    Ok(out)
}

/// The bit pattern of `v` in `bits`, accepting both signed and unsigned ranges.
fn fit(v: i128, bits: u32) -> Option<u64> {
    let lo = -(1i128 << (bits - 1));
    let hi = (1i128 << bits) - 1;
    if v < lo || v > hi {
        return None;
    }
    Some((v & hi) as u64)
}

fn sext(v: u64, bits: u32) -> i64 {
    let s = 64 - bits;
    ((v << s) as i64) >> s
}

fn fits_i32(v: i128) -> bool {
    v >= i32::MIN as i128 && v <= i32::MAX as i128
}

fn set_imm(insn: &mut Instruction, idx: u32, kind: K, v: i128) -> std::result::Result<(), String> {
    let range = || format!("immediate {v:#x} is out of range");
    let narrow = |bits: u32, field: u32| -> std::result::Result<i64, String> {
        let s = sext(fit(v, bits).ok_or_else(range)?, bits);
        if sext(s as u64, field) == s { Ok(s) } else { Err(range()) }
    };
    match kind {
        K::imm8_const_1 => {
            if v != 1 {
                return Err(range());
            }
        }
        K::imm4_m2z => {
            if !(0..16).contains(&v) {
                return Err(range());
            }
            insn.set_immediate8(v as u8);
        }
        K::imm8 => {
            let b = fit(v, 8).ok_or_else(range)? as u8;
            if insn.op_kind(idx) == OpKind::Immediate8_2nd { insn.set_immediate8_2nd(b) } else { insn.set_immediate8(b) }
        }
        K::imm16 => insn.set_immediate16(fit(v, 16).ok_or_else(range)? as u16),
        K::imm32 => insn.set_immediate32(fit(v, 32).ok_or_else(range)? as u32),
        K::imm64 => insn.set_immediate64(fit(v, 64).ok_or_else(range)?),
        K::imm8sex16 => insn.set_immediate8to16(narrow(16, 8)? as i16),
        K::imm8sex32 => insn.set_immediate8to32(narrow(32, 8)? as i32),
        K::imm8sex64 => insn.set_immediate8to64(narrow(64, 8)?),
        K::imm32sex64 => insn.set_immediate32to64(narrow(64, 32)?),
        _ => return Err(range()),
    }
    Ok(())
}

fn size_matches(want: usize, have: usize, keyword: &str, kind: K) -> bool {
    if keyword.is_empty() {
        // Encodings without a size keyword (`lea`, `fxsave`) take any.
        return true;
    }
    if size_word(keyword) == Some(want) || want == have {
        return true;
    }
    // Gather and scatter are often written with the vector width.
    match vsib_class(kind) {
        Register::None => false,
        v => want == v.size(),
    }
}

enum Miss {
    Shape,
    Why(String),
}

fn why<T>(s: impl Into<String>) -> std::result::Result<T, Miss> {
    Err(Miss::Why(s.into()))
}

struct Cand<'f> {
    form: &'f Form,
    bytes: Vec<u8>,
    rank: (u8, u8, usize, u8, usize),
}

fn map_reg(r: Register, actual: Register, shown: Register) -> Option<(Register, bool)> {
    if same_class(r, shown) {
        return Some((if actual == shown { r } else { reg_at(actual.base(), r.number()) }, false));
    }
    if actual != shown && same_class(r, actual) {
        return Some((r, true));
    }
    None
}

fn try_form<'f>(ctx: &Ctx<'_>, line: &Line, form: &'f Form, enc: &mut Encoder, order: usize) -> std::result::Result<Cand<'f>, Miss> {
    if form.slots.len() != line.ops.len() {
        return Err(Miss::Shape);
    }
    let code = form.proto.code();
    let info = code.op_code();
    let mut insn = form.proto;
    let mut loose = form.alias as u8;
    let mut far_abs = 0u8;
    let mut rip_off: Option<i128> = None;
    let mut has_mask_slot = false;

    for (slot, op) in form.slots.iter().zip(&line.ops) {
        match (*slot, *op) {
            (Slot::Reg { idx, actual, shown, fixed }, Op::Reg(r)) => {
                if fixed {
                    if r != shown && r != actual {
                        return Err(Miss::Shape);
                    }
                } else {
                    let (reg, relaxed) = map_reg(r, actual, shown).ok_or(Miss::Shape)?;
                    loose += relaxed as u8;
                    insn.set_op_register(idx, reg);
                }
            }
            (Slot::Reg2 { actual }, Op::Reg(r)) => {
                if !same_class(r, actual) {
                    return Err(Miss::Shape);
                }
                insn.set_op_register(0, r);
                insn.set_op_register(1, r);
            }
            (Slot::Fixed(f), Op::Reg(r)) if f == r => {}
            (Slot::Mask, Op::Reg(r)) if r.is_k() => {
                if r == Register::K0 {
                    return why("k0 cannot be a write mask");
                }
                insn.set_op_mask(r);
                has_mask_slot = true;
            }
            (Slot::Seg, Op::Reg(r)) if r.is_segment_register() => insn.set_segment_prefix(r),
            (Slot::Imm { idx, kind }, Op::Imm(v)) => set_imm(&mut insn, idx, kind, v.v).map_err(Miss::Why)?,
            (Slot::Branch { kind }, Op::Imm(v)) => {
                let target = fit(v.v, 64).ok_or_else(|| Miss::Why("branch target is out of range".into()))?;
                if line.dist == Dist::Short && kind != K::br64_1 {
                    return why("branch target is too far for a short jump");
                }
                if line.dist == Dist::Near && kind == K::br64_1 && (code.is_jcc_short() || code.is_jmp_short()) {
                    return Err(Miss::Shape);
                }
                if line.printed_near && (code.is_jcc_short() || code.is_jmp_short()) {
                    loose += 1;
                }
                insn.set_near_branch64(target);
            }
            (Slot::Mem { kind }, Op::Mem(m)) => {
                if is_string_kind(kind) {
                    let (r64, r32) = match kind {
                        K::seg_rSI => (Register::RSI, Register::ESI),
                        K::seg_rBX_al => (Register::RBX, Register::EBX),
                        _ => (Register::RDI, Register::EDI),
                    };
                    let index_ok = m.index == Register::None || (kind == K::seg_rBX_al && m.index == Register::AL);
                    if !index_ok || m.disp.v != 0 || m.scale != 1 || (m.base != r64 && m.base != r32) {
                        return Err(Miss::Shape);
                    }
                    if let Some(s) = m.size {
                        if !size_matches(s, form.mem_size, form.mem_keyword, kind) {
                            return why("memory operand size does not match");
                        }
                    }
                    let a32 = m.base == r32;
                    for (i, k) in info.op_kinds().iter().enumerate() {
                        if is_string_kind(*k) {
                            set_string(&mut insn, i as u32, *k, a32 || line.addr32);
                        }
                    }
                    if kind != K::es_rDI && m.seg != Register::None {
                        insn.set_segment_prefix(m.seg);
                    }
                    continue;
                }
                let v = vsib_class(kind);
                if (v == Register::None && m.index.is_vector_register()) || (v != Register::None && !same_class(v, m.index)) || m.index == Register::AL {
                    return Err(Miss::Shape);
                }
                if let Some(n) = m.bcst {
                    if form.bcst == 0 || (n != 0 && n != form.bcst) {
                        return why("broadcast does not match this instruction");
                    }
                    insn.set_is_broadcast(true);
                    if let Some(s) = m.size {
                        if s != form.bcst_size && size_word(form.bcst_keyword) != Some(s) && s != form.mem_size {
                            return why("memory operand size does not match");
                        }
                    }
                } else if let Some(s) = m.size {
                    if !size_matches(s, form.mem_size, form.mem_keyword, kind) {
                        return why("memory operand size does not match");
                    }
                    if form.mem_keyword.is_empty() {
                        loose += 1;
                    }
                }
                let d = m.disp.v;
                let plain = m.base == Register::None && m.index == Register::None;
                insn.set_memory_base(m.base);
                insn.set_memory_index(m.index);
                insn.set_memory_index_scale(m.scale);
                insn.set_segment_prefix(m.seg);
                if kind == K::mem_offs {
                    if !plain || m.reach == Reach::Rel {
                        return Err(Miss::Shape);
                    }
                    let addr = fit(d, 64).ok_or_else(|| Miss::Why("address is out of range".into()))?;
                    if line.addr32 && addr > u32::MAX as u64 {
                        return Err(Miss::Shape);
                    }
                    insn.set_memory_displ_size(if line.addr32 { 4 } else { 8 });
                    insn.set_memory_displacement64(addr);
                    if !line.abs && !line.addr32 {
                        far_abs = 2;
                    }
                } else if m.base.is_ip() {
                    insn.set_memory_displ_size(8);
                    if m.disp.sym {
                        insn.set_memory_displacement64(d as u64);
                    } else {
                        if !fits_i32(d) {
                            return why("displacement does not fit in 32 bits");
                        }
                        rip_off = Some(d);
                        insn.set_memory_displacement64(if m.base == Register::EIP { ctx.ip as u32 as u64 } else { ctx.ip });
                    }
                } else if plain {
                    let addr = fit(d, 64).ok_or_else(|| Miss::Why("address is out of range".into()))?;
                    if line.abs {
                        return Err(Miss::Shape);
                    }
                    let no_rip = matches!(kind, K::sibmem | K::mem_mpx | K::mem_mib) || line.addr32;
                    let delta = addr.wrapping_sub(ctx.ip.wrapping_add(8)) as i64 as i128;
                    let reachable = fits_i32(delta + 8) && fits_i32(delta - 8);
                    let segmented = matches!(m.seg, Register::FS | Register::GS) || (m.seg != Register::None && fits_i32(addr as i64 as i128));
                    let rel = match m.reach {
                        Reach::Rel => true,
                        Reach::Abs => false,
                        Reach::Auto => !no_rip && !segmented && reachable,
                    };
                    if rel {
                        insn.set_memory_base(Register::RIP);
                        insn.set_memory_displ_size(8);
                        insn.set_memory_displacement64(addr);
                    } else if line.addr32 && addr <= u32::MAX as u64 {
                        insn.set_memory_displ_size(4);
                        insn.set_memory_displacement64(addr);
                    } else if fits_i32(addr as i64 as i128) {
                        insn.set_memory_displ_size(8);
                        insn.set_memory_displacement64(addr);
                    } else {
                        return why("address is out of range for rip-relative or 32-bit absolute addressing");
                    }
                } else {
                    let a32 = m.base.is_gpr32() || m.index.is_gpr32() || (line.addr32 && m.base == Register::None);
                    let value = if a32 {
                        fit(d, 32).ok_or_else(|| Miss::Why("displacement does not fit in 32 bits".into()))?
                    } else {
                        let s = fit(d, 64).map(|b| b as i64 as i128).unwrap_or(d);
                        if !fits_i32(s) {
                            return why("displacement does not fit in 32 bits");
                        }
                        s as i64 as u64
                    };
                    insn.set_memory_displacement64(value);
                    insn.set_memory_displ_size(if m.base == Register::None {
                        if a32 { 4 } else { 8 }
                    } else if value == 0 {
                        0
                    } else {
                        1
                    });
                }
            }
            _ => return Err(Miss::Shape),
        }
    }

    if line.abs && !info.op_kinds().iter().any(|k| matches!(k, K::mem_offs | K::imm64)) {
        return Err(Miss::Shape);
    }
    if line.far && !(code.is_jmp_far_indirect() || code.is_call_far_indirect() || code.mnemonic() == Mnemonic::Retf) {
        return Err(Miss::Shape);
    }
    if form.data != line.data {
        return why(if line.data != 0 { format!("data{} does not apply here", line.data) } else { format!("this form needs a data{} prefix", form.data) });
    }
    let stringy = info.op_kinds().iter().any(|k| is_string_kind(*k));
    let explicit_string = stringy && form.slots.iter().any(|s| matches!(s, Slot::Mem { .. }));
    if stringy && !explicit_string && line.addr32 {
        for (i, k) in info.op_kinds().iter().enumerate() {
            if is_string_kind(*k) {
                set_string(&mut insn, i as u32, *k, true);
            }
        }
    } else if !explicit_string && form.addr32 != line.addr32 && !(line.addr32 && form.slots.iter().any(|s| matches!(s, Slot::Mem { .. }))) {
        return why("addr32 does not apply here");
    }

    // EVEX decorators.
    if has_mask_slot {
        if line.mask != Register::None {
            return why("only one mask register");
        }
    } else if line.mask != Register::None {
        if !info.can_use_op_mask_register() {
            return why("this instruction takes no mask");
        }
        insn.set_op_mask(line.mask);
    } else if info.require_op_mask_register() {
        return why("this instruction needs a mask register");
    } else {
        insn.set_op_mask(Register::None);
    }
    if line.zero {
        if !info.can_use_zeroing_masking() {
            return why("this instruction takes no zeroing mask");
        }
        insn.set_zeroing_masking(true);
    }
    let in_mem = insn.op_kinds().any(|k| k == OpKind::Memory);
    if line.rc != RoundingControl::None {
        if !info.can_use_rounding_control() || in_mem {
            return why("this instruction takes no rounding control");
        }
        insn.set_rounding_control(line.rc);
    } else if form.proto.rounding_control() != RoundingControl::None && !info.ignores_rounding_control() {
        return Err(Miss::Shape);
    }
    if line.sae {
        if !info.can_suppress_all_exceptions() || in_mem {
            return why("this instruction takes no {sae}");
        }
        insn.set_suppress_all_exceptions(true);
    } else if form.proto.suppress_all_exceptions() {
        return Err(Miss::Shape);
    }

    // Prefixes.
    if line.lock {
        if !info.can_use_lock_prefix() {
            return why("lock does not apply here");
        }
        insn.set_has_lock_prefix(true);
    }
    if line.xacquire {
        if !info.can_use_xacquire_prefix() {
            return why("xacquire does not apply here");
        }
        insn.set_has_xacquire_prefix(true);
    }
    if line.xrelease {
        if !info.can_use_xrelease_prefix() {
            return why("xrelease does not apply here");
        }
        insn.set_has_xrelease_prefix(true);
    }
    if line.rep {
        if !(info.can_use_rep_prefix() || form.proto.has_rep_prefix() || code == Code::Retnq) {
            return why("rep does not apply here");
        }
        insn.set_has_rep_prefix(true);
    }
    if line.repne {
        if !info.can_use_repne_prefix() {
            return why("repne does not apply here");
        }
        insn.set_has_repne_prefix(true);
    }
    if line.bnd {
        if !info.can_use_bnd_prefix() {
            return why("bnd does not apply here");
        }
        insn.set_has_repne_prefix(true);
    }
    if line.notrack {
        if !info.can_use_notrack_prefix() {
            return why("notrack applies to an indirect jmp or call");
        }
        insn.set_segment_prefix(Register::DS);
    }
    if line.seg != Register::None {
        insn.set_segment_prefix(line.seg);
    }

    let mut bytes = encode(enc, &insn, ctx.ip).map_err(Miss::Why)?;
    if let Some(off) = rip_off {
        let target = (ctx.ip as i128 + bytes.len() as i128 + off) as u64;
        insn.set_memory_displacement64(if insn.memory_base() == Register::EIP { target as u32 as u64 } else { target });
        bytes = encode(enc, &insn, ctx.ip).map_err(Miss::Why)?;
    }
    if !info.fwait() {
        let back = decode(&bytes, ctx.ip);
        if back.code() != code || back.len() != bytes.len() {
            return why("invalid operands for this instruction");
        }
    }

    let far_form = !line.far && (code.is_jmp_far_indirect() || code.is_call_far_indirect());
    let class = (info.encoding() == EncodingKind::EVEX) as u8 + if far_form { 2 } else { 0 } + far_abs;
    // On a tie, integer code stores (`mov r/m, r`) and vector code loads.
    let kinds = info.op_kinds();
    let tie = match kinds.first() {
        Some(&k) if is_rm(k) && insn.op_kind(0) == OpKind::Register => {
            if insn.op_register(0).is_gpr() && code.mnemonic() != Mnemonic::Movbe { 0 } else { 1 }
        }
        Some(_) if insn.op_count() > 1 && insn.op_register(0).is_gpr() => 1,
        _ => 0,
    };
    let tie = if matches!(code, Code::Xchg_r16_AX | Code::Xchg_r32_EAX | Code::Xchg_r64_RAX) { 0 } else { tie };
    let len = bytes.len();
    Ok(Cand { form, bytes, rank: (loose, class, len, tie, order) })
}

thread_local! {
    static ENCODER: RefCell<Encoder> = RefCell::new(Encoder::new(64));
}

fn choose(ctx: &Ctx<'_>, line: &Line, name: &str, ids: &[usize]) -> Result<Vec<u8>> {
    let mut cands = Vec::new();
    let mut reason: Option<String> = None;
    ENCODER.with(|enc| {
        let mut enc = enc.borrow_mut();
        for (order, &id) in ids.iter().enumerate() {
            match try_form(ctx, line, &ctx.t.forms[id], &mut enc, order) {
                Ok(c) => cands.push(c),
                Err(Miss::Why(w)) => {
                    let weak = |r: &str| r.starts_with("memory operand size") || r.contains("data16") || r.contains("data64") || r.contains("addr32");
                    if reason.as_deref().is_none_or(weak) {
                        reason = Some(w);
                    }
                }
                Err(Miss::Shape) => {}
            }
        }
    });
    if cands.is_empty() {
        return Err(err(match reason {
            Some(r) => format!("{name}: {r}"),
            None => format!("invalid operands for {name}"),
        }));
    }
    cands.sort_by_key(|c| c.rank);
    let best = cands[0].rank;
    cands.retain(|c| c.rank.0 == best.0 && c.rank.1 == best.1);

    let unsized_mem = line.ops.iter().any(|o| matches!(o, Op::Mem(m) if m.size.is_none() && m.bcst.is_none()));
    if unsized_mem && cands.iter().any(|c| c.form.mem_size != cands[0].form.mem_size) {
        if cands.iter().any(|c| !c.form.shows_size) {
            cands.retain(|c| !c.form.shows_size);
        } else {
            // Defaults the earlier assembler used.
            let fallback = match name {
                "mov" | "add" | "cmp" | "fld" | "push" | "pop" => Some(8),
                "movzx" => Some(1),
                _ => None,
            };
            match fallback.filter(|f| cands.iter().any(|c| c.form.mem_size == *f)) {
                Some(f) => cands.retain(|c| c.form.mem_size == f),
                None => {
                    let mut words: Vec<&str> = Vec::new();
                    let mut sizes: Vec<(usize, &str)> = cands.iter().map(|c| (c.form.mem_size, c.form.mem_keyword)).collect();
                    sizes.sort();
                    for (_, w) in sizes {
                        if !w.is_empty() && !words.contains(&w) {
                            words.push(w);
                        }
                    }
                    if words.len() > 1 {
                        return Err(err(format!("{name} needs a memory size: {} ptr", words.join(", "))));
                    }
                }
            }
        }
    }
    Ok(cands.swap_remove(0).bytes)
}
