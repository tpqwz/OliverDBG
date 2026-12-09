use crate::error::{err, Result};
use iced_x86::code_asm::*;

/// One instruction of Intel syntax. Registers, immediates, and `[reg]`,
/// `[reg+disp]`, `[rip+disp]`. Anything else is still `assemble.full`.
pub fn assemble_line(text: &str, ip: u64) -> Result<Vec<u8>> {
    let text = text.trim();
    if text.is_empty() {
        return Err(err("empty instruction"));
    }
    let mut a = CodeAssembler::new(64).map_err(|e| err(e.to_string()))?;
    encode(&mut a, text, ip)?;
    a.assemble(ip).map_err(|e| err(e.to_string()))
}

fn encode(a: &mut CodeAssembler, text: &str, _ip: u64) -> Result<()> {
    let lower = text.to_ascii_lowercase();
    let (mnem, rest) = split_mnem(&lower);
    match mnem {
        "nop" => a.nop().map_err(ice)?,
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
        "inc" => {
            let r = reg64(rest).ok_or_else(|| err("inc needs a register"))?;
            a.inc(r).map_err(ice)?;
        }
        "dec" => {
            let r = reg64(rest).ok_or_else(|| err("dec needs a register"))?;
            a.dec(r).map_err(ice)?;
        }
        "jmp" => {
            let dest = parse_imm(rest)?;
            a.jmp(dest).map_err(ice)?;
        }
        "call" => {
            let dest = parse_imm(rest)?;
            a.call(dest).map_err(ice)?;
        }
        "je" | "jz" => a.je(parse_imm(rest)?).map_err(ice)?,
        "jne" | "jnz" => a.jne(parse_imm(rest)?).map_err(ice)?,
        "ja" => a.ja(parse_imm(rest)?).map_err(ice)?,
        "jb" | "jc" => a.jb(parse_imm(rest)?).map_err(ice)?,
        "jg" => a.jg(parse_imm(rest)?).map_err(ice)?,
        "jl" => a.jl(parse_imm(rest)?).map_err(ice)?,
        "jae" | "jnc" => a.jae(parse_imm(rest)?).map_err(ice)?,
        "jbe" => a.jbe(parse_imm(rest)?).map_err(ice)?,
        "jge" => a.jge(parse_imm(rest)?).map_err(ice)?,
        "jle" => a.jle(parse_imm(rest)?).map_err(ice)?,
        "mov" => mov(a, rest)?,
        "lea" => lea(a, rest)?,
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
        "imul" => {
            let (d, s) = split_ops(rest)?;
            let rd = reg64(d).ok_or_else(|| err("imul needs a register"))?;
            let rs = reg64(s).ok_or_else(|| err("imul needs a register"))?;
            a.imul_2(rd, rs).map_err(ice)?;
        }
        "xor" => bin(a, rest, |a, d, s| a.xor(d, s), |a, d, s| a.xor(d, s))?,
        "add" => bin(a, rest, |a, d, s| a.add(d, s), |a, d, imm| a.add(d, imm))?,
        "sub" => bin(a, rest, |a, d, s| a.sub(d, s), |a, d, imm| a.sub(d, imm))?,
        "cmp" => bin(a, rest, |a, d, s| a.cmp(d, s), |a, d, imm| a.cmp(d, imm))?,
        "and" => bin(a, rest, |a, d, s| a.and(d, s), |a, d, imm| a.and(d, imm))?,
        "or" => bin(a, rest, |a, d, s| a.or(d, s), |a, d, imm| a.or(d, imm))?,
        "test" => {
            let (d, s) = split_ops(rest)?;
            let rd = reg64(d).ok_or_else(|| err("test needs a register"))?;
            if let Some(rs) = reg64(s) {
                a.test(rd, rs).map_err(ice)?;
            } else {
                a.test(rd, parse_imm(s)? as i32).map_err(ice)?;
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

fn mov(a: &mut CodeAssembler, rest: &str) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    if let Some(rd) = reg64(d) {
        if let Some(rs) = reg64(s) {
            a.mov(rd, rs).map_err(ice)?;
        } else if s.contains('[') {
            a.mov(rd, mem_operand(s)?).map_err(ice)?;
        } else {
            let imm = parse_imm(s)? as i64;
            a.mov(rd, imm).map_err(ice)?;
        }
    } else if d.contains('[') {
        let dest = mem_operand(d)?;
        let rs = reg64(s).ok_or_else(|| err("mov to memory needs a register source"))?;
        a.mov(dest, rs).map_err(ice)?;
    } else {
        return Err(err("mov destination must be a register or [memory]"));
    }
    Ok(())
}

fn lea(a: &mut CodeAssembler, rest: &str) -> Result<()> {
    let (d, s) = split_ops(rest)?;
    let rd = reg64(d).ok_or_else(|| err("lea needs a register"))?;
    a.lea(rd, mem_operand(s)?).map_err(ice)?;
    Ok(())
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

fn mem_operand(text: &str) -> Result<AsmMemoryOperand> {
    let text = text.trim();
    let text = text.strip_prefix("qword ptr").map(|s| s.trim()).unwrap_or(text);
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
            if base.is_some() || rip_base {
                return Err(err("only one base register"));
            }
            base = Some(reg);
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
        (Some(base), Some(index), false) => qword_ptr(base + index * scale + disp),
        (Some(base), None, false) => qword_ptr(base + disp),
        (None, Some(index), false) => qword_ptr(index * scale + disp),
        (None, None, true) => qword_ptr(iced_x86::Register::RIP) + disp,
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

    #[test]
    fn basics() {
        assert_eq!(assemble_line("nop", 0x1000).unwrap(), vec![0x90]);
        assert_eq!(assemble_line("ret", 0x1000).unwrap(), vec![0xc3]);
        assert_eq!(assemble_line("int3", 0x1000).unwrap(), vec![0xcc]);
    }

    #[test]
    fn mov_and_call_round_trip_length() {
        let mov = assemble_line("mov rax, 0x2a", 0x1000).unwrap();
        assert!(mov.len() >= 3);
        let call = assemble_line("call 0x1000", 0x1000).unwrap();
        assert!(!call.is_empty());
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
