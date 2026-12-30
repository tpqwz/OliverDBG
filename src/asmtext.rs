use crate::error::{err, Result};
use iced_x86::code_asm::*;

/// One instruction of Intel syntax. Covers the integer, x87, MMX-sized, and
/// SSE forms the listing prints, including scaled-index memory.
pub fn assemble_line(text: &str, ip: u64) -> Result<Vec<u8>> {
    let text = text.trim();
    if text.is_empty() {
        return Err(err("empty instruction"));
    }
    if let Some(bytes) = fs_rax(text) {
        return Ok(bytes);
    }
    let mut a = CodeAssembler::new(64).map_err(|e| err(e.to_string()))?;
    encode(&mut a, text, ip)?;
    a.assemble(ip).map_err(|e| err(e.to_string()))
}

fn encode(a: &mut CodeAssembler, text: &str, ip: u64) -> Result<()> {
    let lower = text.to_ascii_lowercase();
    let (mnem, rest) = split_mnem(&lower);
    match mnem {
        "endbr64" => a.endbr64().map_err(ice)?,
        "ret" | "retn" => {
            if rest.is_empty() {
                a.ret().map_err(ice)?;
            } else {
                let imm = parse_imm(rest)?;
                a.ret_1(imm as u32).map_err(ice)?;
            }
        }
        "int3" => a.int3().map_err(ice)?,
        "int" => {
            if parse_imm(rest)? != 3 {
                return Err(err("only int 3 is built in"));
            }
            a.int3().map_err(ice)?;
        }
        "push" => push(a, rest)?,
        "pop" => {
            let r = reg64(rest).ok_or_else(|| err("pop needs a register"))?;
            a.pop(r).map_err(ice)?;
        }
        "inc" => inc_dec(a, rest, true)?,
        "dec" => inc_dec(a, rest, false)?,
        "jmp" => jump_or_call(a, rest, ip, true)?,
        "call" => jump_or_call(a, rest, ip, false)?,
        "notrack" => {
            let (next, target) = split_mnem(rest);
            if next != "jmp" {
                return Err(err("notrack applies to jmp"));
            }
            let reg = reg64(target).ok_or_else(|| err("notrack jmp needs a register"))?;
            a.notrack().jmp(reg).map_err(ice)?;
        }
        "hlt" => a.hlt().map_err(ice)?,
        "cld" => a.cld().map_err(ice)?,
        "pause" => a.pause().map_err(ice)?,
        "rep" | "repe" | "repz" | "repne" | "repnz" => repeat_string(a, mnem, rest)?,
        "movzx" => movzx(a, rest, ip)?,
        "nop" => nop(a, rest)?,
        "je" | "jz" => a.je(parse_imm(jump_target(rest))?).map_err(ice)?,
        "jne" | "jnz" => a.jne(parse_imm(jump_target(rest))?).map_err(ice)?,
        "ja" => a.ja(parse_imm(jump_target(rest))?).map_err(ice)?,
        "jb" | "jc" => a.jb(parse_imm(jump_target(rest))?).map_err(ice)?,
        "jg" => a.jg(parse_imm(jump_target(rest))?).map_err(ice)?,
        "jl" => a.jl(parse_imm(jump_target(rest))?).map_err(ice)?,
        "jae" | "jnc" => a.jae(parse_imm(jump_target(rest))?).map_err(ice)?,
        "jbe" => a.jbe(parse_imm(jump_target(rest))?).map_err(ice)?,
        "jge" => a.jge(parse_imm(jump_target(rest))?).map_err(ice)?,
        "jle" => a.jle(parse_imm(jump_target(rest))?).map_err(ice)?,
        "mov" => mov(a, rest, ip)?,
        "lea" => lea(a, rest, ip)?,
        "syscall" => a.syscall().map_err(ice)?,
        "leave" => a.leave().map_err(ice)?,
        "pushfq" => a.pushfq().map_err(ice)?,
        "popfq" => a.popfq().map_err(ice)?,
        "not" => unary(a, rest, |a, r| a.not(r))?,
        "neg" => unary(a, rest, |a, r| a.neg(r))?,
        "shl" => shift(a, rest, |a, r, n| a.shl(r, n))?,
        "shr" => shift(a, rest, |a, r, n| a.shr(r, n))?,
        "sar" => shift(a, rest, |a, r, n| a.sar(r, n))?,
        "xchg" => {
            let (d, s) = split_ops(rest)?;
            let rd = reg64(d).ok_or_else(|| err("xchg needs a register"))?;
            let rs = reg64(s).ok_or_else(|| err("xchg needs a register"))?;
            a.xchg(rd, rs).map_err(ice)?;
        }
        "imul" => imul(a, rest)?,
        "movsxd" => movsxd(a, rest, ip)?,
        "movq" => xmm_rrr(a, rest, |a, d, s| a.movq(d, s), |a, d, g| a.movq(d, g))?,
        "movd" => xmm_movd(a, rest)?,
        "pinsrq" => pinsrq(a, rest)?,
        "xorps" => xmm_bin(a, rest, |a, d, s| a.xorps(d, s))?,
        "addsd" => xmm_bin(a, rest, |a, d, s| a.addsd(d, s))?,
        "fld" => fld(a, rest, ip)?,
        "xor" => {
            if !bin32(a, rest, |a, d, s| a.xor(d, s), |a, d, imm| a.xor(d, imm))? {
                bin(a, rest, |a, d, s| a.xor(d, s), |a, d, imm| a.xor(d, imm))?;
            }
        }
        "add" => add(a, rest, ip)?,
        "sub" => {
            if let Some(bytes) = fs_alu(0x2b, rest) {
                a.db(&bytes).map_err(ice)?;
            } else if !bin32(a, rest, |a, d, s| a.sub(d, s), |a, d, imm| a.sub(d, imm))? {
                bin(a, rest, |a, d, s| a.sub(d, s), |a, d, imm| a.sub(d, imm))?;
            }
        }
        "cmp" => {
            let (d, s) = split_ops(rest)?;
            if d.contains('[') || d.contains("ptr") {
                let mem = mem_sized(d, 8, ip)?;
                a.cmp(mem, parse_imm(s)? as i32).map_err(ice)?;
            } else if !bin32(a, rest, |a, d, s| a.cmp(d, s), |a, d, imm| a.cmp(d, imm))? {
                bin(a, rest, |a, d, s| a.cmp(d, s), |a, d, imm| a.cmp(d, imm))?;
            }
        }
        "and" => {
            if !bin32(a, rest, |a, d, s| a.and(d, s), |a, d, imm| a.and(d, imm))? {
                bin(a, rest, |a, d, s| a.and(d, s), |a, d, imm| a.and(d, imm))?;
            }
        }
        "or" => {
            if !bin32(a, rest, |a, d, s| a.or(d, s), |a, d, imm| a.or(d, imm))? {
                bin(a, rest, |a, d, s| a.or(d, s), |a, d, imm| a.or(d, imm))?;
            }
        }
        "test" => {
            let (d, s) = split_ops(rest)?;
            if let (Some(rd), Some(rs)) = (reg32(d), reg32(s)) {
                a.test(rd, rs).map_err(ice)?;
            } else if let Some(rd) = reg32(d) {
                a.test(rd, parse_imm(s)? as i32).map_err(ice)?;
            } else {
                let rd = reg64(d).ok_or_else(|| err("test needs a register"))?;
                if let Some(rs) = reg64(s) {
                    a.test(rd, rs).map_err(ice)?;
                } else {
                    a.test(rd, parse_imm(s)? as i32).map_err(ice)?;
                }
            }
        }
        other => {
            return Err(err(format!(
                "no built-in encoding for {other}. A plugin can provide assemble.full"
            )))
        }
    }
    Ok(())
}

fn ice(e: iced_x86::IcedError) -> crate::error::Error {
    err(e.to_string())
}

/// `rep movsb` and the other repeated string instructions. The listing prints
/// the implicit operands, and those are ignored: the encoding has none.
fn repeat_string(a: &mut CodeAssembler, prefix: &str, rest: &str) -> Result<()> {
    let (mnem, _) = split_mnem(rest);
    string_op(a, prefix, mnem)
}

fn string_op(a: &mut CodeAssembler, prefix: &str, mnem: &str) -> Result<()> {
    let a = match prefix {
        "rep" => a.rep(),
        "repe" | "repz" => a.repe(),
        "repne" | "repnz" => a.repne(),
        _ => return Err(err("repeat prefix is rep, repe, or repne")),
    };
    match mnem {
        "movsb" => a.movsb().map_err(ice)?,
        "movsw" => a.movsw().map_err(ice)?,
        "movsd" => a.movsd().map_err(ice)?,
        "movsq" => a.movsq().map_err(ice)?,
        "stosb" => a.stosb().map_err(ice)?,
        "stosw" => a.stosw().map_err(ice)?,
        "stosd" => a.stosd().map_err(ice)?,
        "stosq" => a.stosq().map_err(ice)?,
        "lodsb" => a.lodsb().map_err(ice)?,
        "lodsw" => a.lodsw().map_err(ice)?,
        "lodsd" => a.lodsd().map_err(ice)?,
        "lodsq" => a.lodsq().map_err(ice)?,
        "cmpsb" => a.cmpsb().map_err(ice)?,
        "cmpsw" => a.cmpsw().map_err(ice)?,
        "cmpsd" => a.cmpsd().map_err(ice)?,
        "cmpsq" => a.cmpsq().map_err(ice)?,
        "scasb" => a.scasb().map_err(ice)?,
        "scasw" => a.scasw().map_err(ice)?,
        "scasd" => a.scasd().map_err(ice)?,
        "scasq" => a.scasq().map_err(ice)?,
        _ => {
            return Err(err(format!(
                "{prefix} {mnem} is not a string instruction"
            )))
        }
    }
    Ok(())
}

fn jump_target(text: &str) -> &str {
    let text = text.trim();
    text.strip_prefix("short ")
        .or_else(|| text.strip_prefix("near "))
        .unwrap_or(text)
        .trim()
}

fn split_mnem(text: &str) -> (&str, &str) {
    let text = text.trim();
    match text.split_once(char::is_whitespace) {
        Some((m, r)) => (m, r.trim()),
        None => (text, ""),
    }
}

fn split_ops(rest: &str) -> Result<(&str, &str)> {
    let (a, b) = rest
        .split_once(',')
        .ok_or_else(|| err("expected two operands"))?;
    Ok((a.trim(), b.trim()))
}

fn parse_imm(text: &str) -> Result<u64> {
    let text = text.trim();
    if let Some(hex) = text.strip_suffix('h') {
        if !hex.is_empty() && hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return u64::from_str_radix(hex, 16).map_err(|_| err("bad immediate"));
        }
    }
    if let Some(hex) = text.strip_prefix("0x") {
        return u64::from_str_radix(hex, 16).map_err(|_| err("bad immediate"));
    }
    if text.chars().all(|c| c.is_ascii_hexdigit()) && text.chars().any(|c| matches!(c, 'a'..='f'))
    {
        return u64::from_str_radix(text, 16).map_err(|_| err("bad immediate"));
    }
    if let Some(hex) = text.strip_prefix("0n") {
        return hex.parse::<u64>().map_err(|_| err("bad immediate"));
    }
    text.parse::<u64>().or_else(|_| u64::from_str_radix(text, 16)).map_err(|_| err(format!("bad immediate {text}")))
}

fn reg64(name: &str) -> Option<AsmRegister64> {
    Some(match name.trim() {
        "rax" => rax,
        "rcx" => rcx,
        "rdx" => rdx,
        "rbx" => rbx,
        "rsp" => rsp,
        "rbp" => rbp,
        "rsi" => rsi,
        "rdi" => rdi,
        "r8" => r8,
        "r9" => r9,
        "r10" => r10,
        "r11" => r11,
        "r12" => r12,
        "r13" => r13,
        "r14" => r14,
        "r15" => r15,
        _ => return None,
    })
}

fn push(a: &mut CodeAssembler, rest: &str) -> Result<()> {
    if let Some(r) = reg64(rest) {
        a.push(r).map_err(ice)?;
    } else {
        a.push(parse_imm(rest)? as i32).map_err(ice)?;
    }
    Ok(())
}

fn mov(a: &mut CodeAssembler, rest: &str, ip: u64) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    if let Some(rd) = reg64(d) {
        if let Some(mem) = fs_mem(s)? {
            a.mov(rd, mem).map_err(ice)?;
        } else if let Some(abs) = bare_abs(s) {
            a.mov(rd, rip_mem(ip, abs)?).map_err(ice)?;
        } else if let Some(rs) = reg64(s) {
            a.mov(rd, rs).map_err(ice)?;
        } else if s.contains('[') {
            a.mov(rd, mem_operand(s)?).map_err(ice)?;
        } else {
            let imm = parse_imm(s)? as i64;
            a.mov(rd, imm).map_err(ice)?;
        }
    } else if let Some(rd) = reg32(d) {
        if let Some(rs) = reg32(s) {
            a.mov(rd, rs).map_err(ice)?;
        } else if s.contains('[') || s.contains("ptr") {
            a.mov(rd, mem_sized(s, 4, ip)?).map_err(ice)?;
        } else {
            a.mov(rd, parse_imm(s)? as i32).map_err(ice)?;
        }
    } else if d.contains('[') || d.contains("ptr") {
        let size = if reg32(s).is_some() {
            4
        } else if reg64(s).is_some() {
            8
        } else {
            0
        };
        let dest = mem_sized(d, if size == 0 { 8 } else { size }, ip)?;
        if let Some(rs) = reg64(s) {
            a.mov(dest, rs).map_err(ice)?;
        } else if let Some(rs) = reg32(s) {
            a.mov(dest, rs).map_err(ice)?;
        } else {
            a.mov(dest, parse_imm(s)? as i32).map_err(ice)?;
        }
    } else {
        return Err(err("mov destination must be a register or [memory]"));
    }
    Ok(())
}

fn lea(a: &mut CodeAssembler, rest: &str, ip: u64) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let rd = reg64(d).ok_or_else(|| err("lea needs a register"))?;
    if let Some(abs) = bare_abs(s) {
        a.lea(rd, rip_mem(ip, abs)?).map_err(ice)?;
    } else {
        a.lea(rd, mem_operand(s)?).map_err(ice)?;
    }
    Ok(())
}

fn rip_mem(ip: u64, abs: u64) -> Result<AsmMemoryOperand> {
    let _ = ip;
    // iced treats a RIP displacement as the target address and emits the relative field.
    Ok(qword_ptr(iced_x86::Register::RIP) + (abs as i64))
}

fn bare_abs(text: &str) -> Option<u64> {
    let inner = text.trim().strip_prefix('[')?.strip_suffix(']')?;
    if inner.contains(['+', '-', '*']) {
        return None;
    }
    parse_imm(inner).ok()
}

fn fs_mem(text: &str) -> Result<Option<AsmMemoryOperand>> {
    let _ = text;
    Ok(None)
}

fn fs_rax(text: &str) -> Option<Vec<u8>> {
    let lower = text.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("mov rax,fs:")?;
    let disp = bare_abs(rest)? as u32;
    let mut out = vec![0x64, 0x48, 0x8b, 0x04, 0x25];
    out.extend(disp.to_le_bytes());
    Some(out)
}

fn reg8(name: &str) -> Option<AsmRegister8> {
    Some(match name.trim() {
        "al" => al,
        "cl" => cl,
        "dl" => dl,
        "bl" => bl,
        "ah" => ah,
        "ch" => ch,
        "dh" => dh,
        "bh" => bh,
        "spl" => spl,
        "bpl" => bpl,
        "sil" => sil,
        "dil" => dil,
        "r8b" => r8b,
        "r9b" => r9b,
        "r10b" => r10b,
        "r11b" => r11b,
        "r12b" => r12b,
        "r13b" => r13b,
        "r14b" => r14b,
        "r15b" => r15b,
        _ => return None,
    })
}

fn movzx(a: &mut CodeAssembler, rest: &str, ip: u64) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let mem = mem_sized(s, 1, ip)?;
    if let Some(rd) = reg32(d) {
        a.movzx(rd, mem).map_err(ice)?;
    } else if let Some(rd) = reg64(d) {
        a.movzx(rd, mem).map_err(ice)?;
    } else {
        return Err(err("movzx needs a register"));
    }
    Ok(())
}

fn add(a: &mut CodeAssembler, rest: &str, ip: u64) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    if let Some(rd) = reg8(d) {
        if s.contains('[') || s.contains("ptr") {
            a.add(rd, mem_sized(s, 1, ip)?).map_err(ice)?;
        } else if let Some(rs) = reg8(s) {
            a.add(rd, rs).map_err(ice)?;
        } else {
            a.add(rd, parse_imm(s)? as i32).map_err(ice)?;
        }
        return Ok(());
    }
    if d.contains('[') || d.contains("ptr") {
        let size = if reg8(s).is_some() {
            1
        } else if reg32(s).is_some() {
            4
        } else {
            8
        };
        let mem = mem_sized(d, size, ip)?;
        if let Some(rs) = reg8(s) {
            a.add(mem, rs).map_err(ice)?;
        } else if let Some(rs) = reg32(s) {
            a.add(mem, rs).map_err(ice)?;
        } else if let Some(rs) = reg64(s) {
            a.add(mem, rs).map_err(ice)?;
        } else {
            a.add(mem, parse_imm(s)? as i32).map_err(ice)?;
        }
        return Ok(());
    }
    if !bin32(a, rest, |a, d, s| a.add(d, s), |a, d, imm| a.add(d, imm))? {
        bin(a, rest, |a, d, s| a.add(d, s), |a, d, imm| a.add(d, imm))?;
    }
    Ok(())
}

fn reg32(name: &str) -> Option<AsmRegister32> {
    Some(match name.trim() {
        "eax" => eax,
        "ecx" => ecx,
        "edx" => edx,
        "ebx" => ebx,
        "esp" => esp,
        "ebp" => ebp,
        "esi" => esi,
        "edi" => edi,
        "r8d" => r8d,
        "r9d" => r9d,
        "r10d" => r10d,
        "r11d" => r11d,
        "r12d" => r12d,
        "r13d" => r13d,
        "r14d" => r14d,
        "r15d" => r15d,
        _ => return None,
    })
}

fn unary(
    a: &mut CodeAssembler,
    rest: &str,
    op: impl FnOnce(&mut CodeAssembler, AsmRegister64) -> std::result::Result<(), iced_x86::IcedError>,
) -> Result<()> {
    let rd = reg64(rest).ok_or_else(|| err("needs a register"))?;
    op(a, rd).map_err(ice)?;
    Ok(())
}

fn shift(
    a: &mut CodeAssembler,
    rest: &str,
    op: impl FnOnce(&mut CodeAssembler, AsmRegister64, u32) -> std::result::Result<(), iced_x86::IcedError>,
) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let rd = reg64(d).ok_or_else(|| err("shift needs a register"))?;
    let n = parse_imm(s)?;
    if n > 63 {
        return Err(err("shift count is too large"));
    }
    op(a, rd, n as u32).map_err(ice)?;
    Ok(())
}

macro_rules! mem_size {
    ($size:expr, $mem:expr) => {
        match $size {
            1 => byte_ptr($mem),
            2 => word_ptr($mem),
            4 => dword_ptr($mem),
            _ => qword_ptr($mem),
        }
    };
}

fn mem_sized(text: &str, default_size: i32, _ip: u64) -> Result<AsmMemoryOperand> {
    let (size, text) = strip_ptr_size(text, default_size);
    if let Some(abs) = bare_abs(text) {
        return sized_rip(size, abs);
    }
    mem_operand_sized(text, size)
}

fn strip_ptr_size(text: &str, default_size: i32) -> (i32, &str) {
    let text = text.trim();
    for (prefix, size) in [
        ("byte ptr", 1),
        ("word ptr", 2),
        ("dword ptr", 4),
        ("qword ptr", 8),
        ("xmmword ptr", 16),
    ] {
        if let Some(rest) = text.strip_prefix(prefix) {
            return (size, rest.trim());
        }
    }
    (default_size, text)
}

fn sized_rip(size: i32, abs: u64) -> Result<AsmMemoryOperand> {
    let disp = abs as i64;
    Ok(match size {
        1 => byte_ptr(iced_x86::Register::RIP) + disp,
        2 => word_ptr(iced_x86::Register::RIP) + disp,
        4 => dword_ptr(iced_x86::Register::RIP) + disp,
        _ => qword_ptr(iced_x86::Register::RIP) + disp,
    })
}

fn mem_operand(text: &str) -> Result<AsmMemoryOperand> {
    mem_operand_sized(text, 8)
}

fn mem_operand_sized(text: &str, size: i32) -> Result<AsmMemoryOperand> {
    let text = text.trim();
    let (_size, text) = strip_ptr_size(text, size);
    let size = _size;
    let inner = text
        .strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .ok_or_else(|| err("memory operand needs [base], [base+disp], or [base+index*scale]"))?;
    let inner: String = inner.chars().filter(|c| !c.is_whitespace()).collect();
    let mut base = None;
    let mut index = None;
    let mut scale = 1i32;
    let mut disp = 0i32;
    let mut saw_disp = false;
    let mut rip_base = false;
    for term in split_mem_terms(&inner)? {
        if let Some((reg, sc)) = scaled(&term)? {
            if index.is_some() {
                return Err(err("only one index register"));
            }
            if reg64_name_is_rsp(&term) {
                return Err(err("rsp cannot be an index"));
            }
            index = Some(reg);
            scale = sc;
        } else if term == "rip" {
            if base.is_some() || rip_base {
                return Err(err("only one base register"));
            }
            rip_base = true;
        } else if let Some(reg) = reg64(&term) {
            if base.is_none() && !rip_base {
                base = Some(reg);
            } else if index.is_none() {
                index = Some(reg);
                scale = 1;
            } else {
                return Err(err("only one base register"));
            }
        } else {
            if saw_disp {
                return Err(err(format!("bad memory term {term}")));
            }
            disp = parse_disp(&term)?;
            saw_disp = true;
        }
    }
    if rip_base && index.is_some() {
        return Err(err("rip memory cannot have an index"));
    }
    Ok(match (base, index, rip_base) {
        (Some(base), Some(index), false) => mem_size!(size, base + index * scale + disp),
        (Some(base), None, false) => mem_size!(size, base + disp),
        (None, Some(index), false) => mem_size!(size, index * scale + disp),
        (None, None, true) => mem_size!(size, iced_x86::Register::RIP) + disp,
        _ => return Err(err("memory operand needs a register")),
    })
}

fn split_mem_terms(inner: &str) -> Result<Vec<String>> {
    if inner.is_empty() {
        return Err(err("empty memory operand"));
    }
    let mut terms = Vec::new();
    let mut cur = String::new();
    for c in inner.chars() {
        if (c == '+' || c == '-') && !cur.is_empty() {
            terms.push(std::mem::take(&mut cur));
            if c == '-' {
                cur.push('-');
            }
        } else {
            cur.push(c);
        }
    }
    if !cur.is_empty() {
        terms.push(cur);
    }
    if terms.is_empty() {
        return Err(err("empty memory operand"));
    }
    Ok(terms)
}

fn scaled(term: &str) -> Result<Option<(AsmRegister64, i32)>> {
    let Some((reg, raw)) = term.split_once('*') else {
        return Ok(None);
    };
    let reg = reg64(reg).ok_or_else(|| err(format!("bad index {reg}")))?;
    let scale = parse_imm(raw)? as i32;
    if !matches!(scale, 1 | 2 | 4 | 8) {
        return Err(err("scale must be 1, 2, 4, or 8"));
    }
    Ok(Some((reg, scale)))
}

fn reg64_name_is_rsp(term: &str) -> bool {
    term.split_once('*').is_some_and(|(reg, _)| reg == "rsp")
}

fn parse_disp(text: &str) -> Result<i32> {
    let text = text.trim();
    let neg = text.starts_with('-');
    let text = text.trim_start_matches(['+', '-']);
    let value = parse_imm(text)? as i64;
    let value = if neg { -value } else { value };
    i32::try_from(value).map_err(|_| err("displacement does not fit in 32 bits"))
}

fn bin32(
    a: &mut CodeAssembler,
    rest: &str,
    rr: impl FnOnce(&mut CodeAssembler, AsmRegister32, AsmRegister32) -> std::result::Result<(), iced_x86::IcedError>,
    ri: impl FnOnce(&mut CodeAssembler, AsmRegister32, i32) -> std::result::Result<(), iced_x86::IcedError>,
) -> Result<bool> {
    let (d, s) = split_ops(rest)?;
    let Some(rd) = reg32(d) else {
        return Ok(false);
    };
    if let Some(rs) = reg32(s) {
        rr(a, rd, rs).map_err(ice)?;
    } else if !s.contains('[') {
        ri(a, rd, parse_imm(s)? as i32).map_err(ice)?;
    } else {
        return Ok(false);
    }
    Ok(true)
}

fn nop(a: &mut CodeAssembler, rest: &str) -> Result<()> {
    let compact: String = rest.chars().filter(|c| !c.is_whitespace()).collect();
    let bytes: &[u8] = match compact.as_str() {
        "" => return a.nop().map_err(ice),
        "[rax]" => &[0x0f, 0x1f, 0x00],
        "[rax+rax]" => &[0x66, 0x0f, 0x1f, 0x44, 0x00, 0x00],
        _ => return Err(err(format!("nop {rest} is not built in"))),
    };
    a.db(bytes).map_err(ice)?;
    Ok(())
}

fn inc_dec(a: &mut CodeAssembler, rest: &str, inc: bool) -> Result<()> {
    if let Some(reg) = reg64(rest) {
        if inc {
            a.inc(reg).map_err(ice)?;
        } else {
            a.dec(reg).map_err(ice)?;
        }
    } else if let Some(reg) = reg32(rest) {
        if inc {
            a.inc(reg).map_err(ice)?;
        } else {
            a.dec(reg).map_err(ice)?;
        }
    } else {
        return Err(err("inc/dec needs a register"));
    }
    Ok(())
}

fn jump_or_call(a: &mut CodeAssembler, rest: &str, ip: u64, jump: bool) -> Result<()> {
    let rest = jump_target(rest);
    if let Some(reg) = reg64(rest) {
        if jump {
            a.jmp(reg).map_err(ice)?;
        } else {
            a.call(reg).map_err(ice)?;
        }
    } else if rest.contains('[') || rest.contains("ptr") {
        let mem = mem_sized(rest, 8, ip)?;
        if jump {
            a.jmp(mem).map_err(ice)?;
        } else {
            a.call(mem).map_err(ice)?;
        }
    } else {
        let dest = parse_imm(rest)?;
        if jump {
            a.jmp(dest).map_err(ice)?;
        } else {
            a.call(dest).map_err(ice)?;
        }
    }
    Ok(())
}

fn imul(a: &mut CodeAssembler, rest: &str) -> Result<()> {
    let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
    if parts.len() == 3 {
        let rd = reg64(parts[0]).ok_or_else(|| err("imul needs a register"))?;
        let rs = reg64(parts[1]).ok_or_else(|| err("imul needs a register"))?;
        a.imul_3(rd, rs, parse_imm(parts[2])? as i32).map_err(ice)?;
        return Ok(());
    }
    let (d, s) = split_ops(rest)?;
    let rd = reg64(d).ok_or_else(|| err("imul needs a register"))?;
    let rs = reg64(s).ok_or_else(|| err("imul needs a register"))?;
    a.imul_2(rd, rs).map_err(ice)?;
    Ok(())
}

fn movsxd(a: &mut CodeAssembler, rest: &str, ip: u64) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let rd = reg64(d).ok_or_else(|| err("movsxd needs a 64-bit destination"))?;
    if s.contains('[') || s.contains("ptr") {
        a.movsxd(rd, mem_sized(s, 4, ip)?).map_err(ice)?;
    } else {
        let rs = reg32(s).ok_or_else(|| err("movsxd source must be a 32-bit register or memory"))?;
        a.movsxd(rd, rs).map_err(ice)?;
    }
    Ok(())
}

fn xmm_bin(
    a: &mut CodeAssembler,
    rest: &str,
    op: impl FnOnce(&mut CodeAssembler, AsmRegisterXmm, AsmRegisterXmm) -> std::result::Result<(), iced_x86::IcedError>,
) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let rd = xmm_reg(d).ok_or_else(|| err("xmm register"))?;
    let rs = xmm_reg(s).ok_or_else(|| err("xmm register"))?;
    op(a, rd, rs).map_err(ice)?;
    Ok(())
}

fn xmm_rrr(
    a: &mut CodeAssembler,
    rest: &str,
    xx: impl FnOnce(&mut CodeAssembler, AsmRegisterXmm, AsmRegisterXmm) -> std::result::Result<(), iced_x86::IcedError>,
    xg: impl FnOnce(&mut CodeAssembler, AsmRegisterXmm, AsmRegister64) -> std::result::Result<(), iced_x86::IcedError>,
) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let rd = xmm_reg(d).ok_or_else(|| err("movq needs an xmm destination"))?;
    if let Some(rs) = xmm_reg(s) {
        xx(a, rd, rs).map_err(ice)?;
    } else if let Some(rg) = reg64(s) {
        xg(a, rd, rg).map_err(ice)?;
    } else {
        return Err(err("movq source must be xmm or a 64-bit register"));
    }
    Ok(())
}

fn xmm_movd(a: &mut CodeAssembler, rest: &str) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let rd = xmm_reg(d).ok_or_else(|| err("movd needs an xmm destination"))?;
    let rs = reg32(s).ok_or_else(|| err("movd source must be a 32-bit register"))?;
    a.movd(rd, rs).map_err(ice)?;
    Ok(())
}

fn pinsrq(a: &mut CodeAssembler, rest: &str) -> Result<()> {
    let parts: Vec<&str> = rest.split(',').map(str::trim).collect();
    if parts.len() != 3 {
        return Err(err("pinsrq xmm, reg, imm"));
    }
    let rd = xmm_reg(parts[0]).ok_or_else(|| err("pinsrq needs xmm"))?;
    let rs = reg64(parts[1]).ok_or_else(|| err("pinsrq needs a 64-bit register"))?;
    a.pinsrq(rd, rs, parse_imm(parts[2])? as u32).map_err(ice)?;
    Ok(())
}

fn fld(a: &mut CodeAssembler, rest: &str, ip: u64) -> Result<()> {
    if rest.contains('[') || rest.contains("ptr") {
        let mem_text = rest.split(',').next_back().unwrap_or(rest).trim();
        a.fld(mem_sized(mem_text, 8, ip)?).map_err(ice)?;
        return Ok(());
    }
    let slot = rest.split("st(").nth(1).and_then(|s| s.chars().next()).and_then(|c| c.to_digit(10));
    let reg = st_reg(slot.unwrap_or(0)).ok_or_else(|| err("fld needs st or memory"))?;
    a.fld(reg).map_err(ice)?;
    Ok(())
}

fn fs_alu(opcode: u8, rest: &str) -> Option<Vec<u8>> {
    let (dest, src) = rest.split_once(',')?;
    let src = src.trim().strip_prefix("fs:")?;
    let disp = bare_abs(src)? as u32;
    let code = gpr_code(dest.trim())?;
    let rex = 0x48 | if code >= 8 { 0x04 } else { 0 };
    let modrm = ((code & 7) << 3) | 0x04;
    let mut out = vec![0x64, rex, opcode, modrm, 0x25];
    out.extend(disp.to_le_bytes());
    Some(out)
}

fn gpr_code(name: &str) -> Option<u8> {
    Some(match name {
        "rax" => 0,
        "rcx" => 1,
        "rdx" => 2,
        "rbx" => 3,
        "rsp" => 4,
        "rbp" => 5,
        "rsi" => 6,
        "rdi" => 7,
        "r8" => 8,
        "r9" => 9,
        "r10" => 10,
        "r11" => 11,
        "r12" => 12,
        "r13" => 13,
        "r14" => 14,
        "r15" => 15,
        _ => return None,
    })
}

fn xmm_reg(name: &str) -> Option<AsmRegisterXmm> {
    Some(match name.trim() {
        "xmm0" => xmm0,
        "xmm1" => xmm1,
        "xmm2" => xmm2,
        "xmm3" => xmm3,
        "xmm4" => xmm4,
        "xmm5" => xmm5,
        "xmm6" => xmm6,
        "xmm7" => xmm7,
        "xmm8" => xmm8,
        "xmm9" => xmm9,
        "xmm10" => xmm10,
        "xmm11" => xmm11,
        "xmm12" => xmm12,
        "xmm13" => xmm13,
        "xmm14" => xmm14,
        "xmm15" => xmm15,
        _ => return None,
    })
}

fn st_reg(n: u32) -> Option<AsmRegisterSt> {
    Some(match n {
        0 => st0,
        1 => st1,
        2 => st2,
        3 => st3,
        4 => st4,
        5 => st5,
        6 => st6,
        7 => st7,
        _ => return None,
    })
}

fn bin(
    a: &mut CodeAssembler,
    rest: &str,
    rr: impl FnOnce(&mut CodeAssembler, AsmRegister64, AsmRegister64) -> std::result::Result<(), iced_x86::IcedError>,
    ri: impl FnOnce(&mut CodeAssembler, AsmRegister64, i32) -> std::result::Result<(), iced_x86::IcedError>,
) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let rd = reg64(d).ok_or_else(|| err("destination must be a register"))?;
    if let Some(rs) = reg64(s) {
        rr(a, rd, rs).map_err(ice)?;
    } else {
        let imm = parse_imm(s)? as i32;
        ri(a, rd, imm).map_err(ice)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use object::{Object, ObjectSection};

    #[test]
    fn basics() {
        assert_eq!(assemble_line("nop", 0x1000).unwrap(), vec![0x90]);
    }

    #[test]
    fn formatter_text_round_trips() {
        let samples: &[&[u8]] = &[
            &[0xf3, 0x0f, 0x1e, 0xfa],
            &[0x90],
            &[0x55],
            &[0x48, 0x89, 0xe5],
            &[0x48, 0x83, 0xec, 0x10],
            &[0x31, 0xc0],
            &[0xb9, 0x00, 0x00, 0x00, 0x00],
            &[0x48, 0x8d, 0x45, 0xf0],
            &[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00],
            &[0xbf, 0x20, 0x4e, 0x00, 0x00],
            &[0xe9, 0xff, 0x00, 0x00, 0x00],
            &[0xe8, 0x00, 0x00, 0x00, 0x00],
            &[0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00],
            &[0x48, 0x89, 0x05, 0x00, 0x00, 0x00, 0x00],
            &[0x48, 0x89, 0x45, 0xf8],
        ];
        for bytes in samples {
            let text = crate::disasm::disassemble(bytes, 0x1000, 1, 64)[0].text.clone();
            let got = assemble_line(&text, 0x1000).unwrap_or_else(|e| panic!("{text}: {e}"));
            assert_eq!(got, *bytes, "{text}");
        }
        assert_eq!(assemble_line("ret", 0x1000).unwrap(), vec![0xc3]);
        assert_eq!(assemble_line("int3", 0x1000).unwrap(), vec![0xcc]);
        assert_eq!(assemble_line("rep movsb [rdi],[rsi]", 0x1000).unwrap(), vec![0xf3, 0xa4]);
        assert_eq!(assemble_line("rep movsq", 0x1000).unwrap(), vec![0xf3, 0x48, 0xa5]);
        assert_eq!(assemble_line("repe cmpsb", 0x1000).unwrap(), vec![0xf3, 0xa6]);
        assert_eq!(assemble_line("repne scasb", 0x1000).unwrap(), vec![0xf2, 0xae]);
    }

    #[test]
    fn mov_and_call_round_trip_length() {
        let mov = assemble_line("mov rax, 0x2a", 0x1000).unwrap();
        assert!(mov.len() >= 3);
        let call = assemble_line("call 0x1000", 0x1000).unwrap();
        assert!(!call.is_empty());
    }

    #[test]
    fn fixture_text_and_sse_round_trip() {
        let path = std::path::PathBuf::from(env!("OUT_DIR")).join("loop");
        let data = std::fs::read(&path).expect("loop fixture");
        let obj = object::File::parse(&*data).expect("elf");
        let mut failures = Vec::new();
        let mut seen = 0usize;
        for section in obj.sections() {
            let Ok(name) = section.name() else { continue };
            if name != ".text" {
                continue;
            }
            let Ok(bytes) = section.data() else { continue };
            let decoded = crate::disasm::disassemble(bytes, section.address(), 100_000, 64);
            for insn in decoded {
                if insn.text.starts_with("db ") || insn.text == "db" {
                    continue;
                }
                seen += 1;
                match assemble_line(&insn.text, insn.addr) {
                    Ok(got) => {
                        let again = crate::disasm::disassemble(&got, insn.addr, 1, 64);
                        let back = again.first().map(|d| d.text.as_str()).unwrap_or("");
                        if back != insn.text {
                            failures.push(format!("{:#x} {} -> {back} bytes {got:02x?}", insn.addr, insn.text));
                        }
                    }
                    Err(e) => failures.push(format!("{:#x} {}: {e}", insn.addr, insn.text)),
                }
            }
        }
        let extra: &[&[u8]] = &[
            &[0x48, 0x8b, 0x04, 0x8b],
            &[0xdd, 0x00],
            &[0xd9, 0xc0],
            &[0x0f, 0x57, 0xc0],
            &[0xf2, 0x0f, 0x58, 0xc1],
            &[0x66, 0x0f, 0x6e, 0xc0],
        ];
        for bytes in extra {
            let text = crate::disasm::disassemble(bytes, 0x1000, 1, 64)[0].text.clone();
            match assemble_line(&text, 0x1000) {
                Ok(got) => {
                    let back = crate::disasm::disassemble(&got, 0x1000, 1, 64);
                    if back.first().map(|d| d.text.as_str()) != Some(text.as_str()) {
                        failures.push(format!("extra {text} -> {}", back.first().map(|d| d.text.as_str()).unwrap_or("")));
                    }
                }
                Err(e) => failures.push(format!("extra {text}: {e}")),
            }
        }
        assert!(seen > 50, "disassembled {seen} instructions");
        assert!(failures.is_empty(), "{} failures\n{}", failures.len(), failures.join("\n"));
    }

    #[test]
    fn memory_and_common_patches() {
        assert_eq!(assemble_line("mov rax, [rbx]", 0x1000).unwrap(), vec![0x48, 0x8b, 0x03]);
        assert_eq!(assemble_line("mov [rbx], rax", 0x1000).unwrap(), vec![0x48, 0x89, 0x03]);
        assert_eq!(assemble_line("lea rax, [rbx+8]", 0x1000).unwrap(), vec![0x48, 0x8d, 0x43, 0x08]);
        assert_eq!(assemble_line("syscall", 0x1000).unwrap(), vec![0x0f, 0x05]);
        assert_eq!(assemble_line("leave", 0x1000).unwrap(), vec![0xc9]);
        assert_eq!(assemble_line("shl rax, 3", 0x1000).unwrap(), vec![0x48, 0xc1, 0xe0, 0x03]);
        assert_eq!(
            assemble_line("mov rax, [rbx+rcx*4]", 0x1000).unwrap(),
            vec![0x48, 0x8b, 0x04, 0x8b]
        );
        assert_eq!(
            assemble_line("mov rax, [rbx+rcx*8+0x10]", 0x1000).unwrap(),
            vec![0x48, 0x8b, 0x44, 0xcb, 0x10]
        );
    }
}
