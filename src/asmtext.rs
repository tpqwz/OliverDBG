use crate::error::{err, Result};
use iced_x86::code_asm::*;

/// One instruction of Intel syntax, enough to patch a byte or plant a branch.
/// A full assembler is the `assemble.full` extension.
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
    let rd = reg64(d).ok_or_else(|| err("mov destination must be a register in the built-in assembler"))?;
    if let Some(rs) = reg64(s) {
        a.mov(rd, rs).map_err(ice)?;
    } else {
        let imm = parse_imm(s)? as i64;
        a.mov(rd, imm).map_err(ice)?;
    }
    Ok(())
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
}
