use iced_x86::{
    Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter, Mnemonic, OpKind, Register,
};
use std::collections::VecDeque;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    pub at: u64,
    pub cases: Vec<u64>,
    pub default_target: Option<u64>,
}

/// Jump tables. Two shapes:
/// a relative dword table (`lea`, `movsxd` scale 4, `add`, `jmp reg`), and
/// an absolute qword table (`jmp qword ptr [index*8+table]`).
/// `read` fills the buffer from that address and returns false if it cannot.
pub fn switches(bytes: &[u8], base: u64, read: &dyn Fn(u64, &mut [u8]) -> bool) -> Vec<Switch> {
    let mut decoder = Decoder::with_ip(64, bytes, base, DecoderOptions::NONE);
    let mut recent: VecDeque<Instruction> = VecDeque::new();
    let mut out = Vec::new();
    let mut instr = Instruction::default();
    while decoder.can_decode() && out.len() < 64 {
        decoder.decode_out(&mut instr);
        if instr.is_invalid() {
            break;
        }
        if instr.mnemonic() == Mnemonic::Jmp {
            let found = if instr.op_kind(0) == OpKind::Register {
                match_switch(&recent, &instr, read)
            } else if instr.op_kind(0) == OpKind::Memory {
                match_abs_switch(&recent, &instr, read)
            } else {
                None
            };
            if let Some(found) = found {
                out.push(found);
            }
        }
        recent.push_back(instr);
        if recent.len() > 12 {
            recent.pop_front();
        }
    }
    out
}

fn match_switch(
    recent: &VecDeque<Instruction>,
    jmp: &Instruction,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<Switch> {
    let dest = jmp.op_register(0).full_register();
    let add = recent.iter().rev().find(|insn| {
        insn.mnemonic() == Mnemonic::Add
            && insn.op_kind(0) == OpKind::Register
            && insn.op_kind(1) == OpKind::Register
            && insn.op_register(0).full_register() == dest
    })?;
    let base_reg = add.op_register(1).full_register();
    let movsxd = recent.iter().rev().find(|insn| {
        insn.mnemonic() == Mnemonic::Movsxd
            && insn.op_register(0).full_register() == dest
            && insn.op_kind(1) == OpKind::Memory
            && insn.memory_index_scale() == 4
            && insn.memory_base().full_register() == base_reg
    })?;
    let index = movsxd.memory_index().full_register();
    let lea = recent.iter().rev().find(|insn| {
        insn.mnemonic() == Mnemonic::Lea
            && insn.op_register(0).full_register() == base_reg
            && insn.memory_base() == Register::RIP
    })?;
    let table = lea.ip_rel_memory_address();
    let cmp = recent.iter().rev().find(|insn| {
        insn.mnemonic() == Mnemonic::Cmp
            && insn.op_kind(0) == OpKind::Register
            && insn.op_register(0).full_register() == index
            && is_immediate(insn.op_kind(1))
    })?;
    let bound = cmp.immediate(1);
    if bound > 64 {
        return None;
    }
    let mut cases = Vec::with_capacity(bound as usize + 1);
    for slot in 0..=bound {
        let mut buf = [0u8; 4];
        if !read(table.wrapping_add(slot * 4), &mut buf) {
            return None;
        }
        let rel = i32::from_le_bytes(buf);
        cases.push(table.wrapping_add(rel as i64 as u64));
    }
    let default_target = recent
        .iter()
        .rev()
        .find(|insn| insn.mnemonic() == Mnemonic::Ja)
        .map(|insn| insn.near_branch_target())
        .filter(|target| *target != 0);
    Some(Switch {
        at: jmp.ip(),
        cases,
        default_target,
    })
}

/// `jmp qword ptr [index*8+table]`. The table address is the displacement,
/// or the target of a preceding `lea` when the jump uses that register as a base.
/// Each slot is an absolute address.
fn match_abs_switch(
    recent: &VecDeque<Instruction>,
    jmp: &Instruction,
    read: &dyn Fn(u64, &mut [u8]) -> bool,
) -> Option<Switch> {
    if jmp.memory_index_scale() != 8 {
        return None;
    }
    let index = jmp.memory_index();
    if index == Register::None {
        return None;
    }
    let index = index.full_register();
    let table = abs_table(jmp, recent)?;
    let cmp = recent.iter().rev().find(|insn| {
        insn.mnemonic() == Mnemonic::Cmp
            && insn.op_kind(0) == OpKind::Register
            && insn.op_register(0).full_register() == index
            && is_immediate(insn.op_kind(1))
    })?;
    let bound = cmp.immediate(1);
    if bound > 64 {
        return None;
    }
    let mut cases = Vec::with_capacity(bound as usize + 1);
    for slot in 0..=bound {
        let mut buf = [0u8; 8];
        if !read(table.wrapping_add(slot * 8), &mut buf) {
            return None;
        }
        cases.push(u64::from_le_bytes(buf));
    }
    let default_target = recent
        .iter()
        .rev()
        .find(|insn| insn.mnemonic() == Mnemonic::Ja)
        .map(|insn| insn.near_branch_target())
        .filter(|target| *target != 0);
    Some(Switch {
        at: jmp.ip(),
        cases,
        default_target,
    })
}

fn abs_table(jmp: &Instruction, recent: &VecDeque<Instruction>) -> Option<u64> {
    let base = jmp.memory_base();
    if base == Register::RIP {
        return Some(jmp.ip_rel_memory_address());
    }
    if base == Register::None {
        return Some(jmp.memory_displacement64());
    }
    let lea = recent.iter().rev().find(|insn| {
        insn.mnemonic() == Mnemonic::Lea
            && insn.op_register(0).full_register() == base.full_register()
            && insn.memory_base() == Register::RIP
    })?;
    Some(lea.ip_rel_memory_address())
}

/// If `ip` is a PLT stub (`endbr64` then `jmp [rip+disp]`, or just the jump),
/// return the GOT address it loads.
pub fn plt_got(bytes: &[u8], ip: u64) -> Option<u64> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    if !decoder.can_decode() {
        return None;
    }
    decoder.decode_out(&mut insn);
    if insn.mnemonic() == Mnemonic::Endbr64 && decoder.can_decode() {
        decoder.decode_out(&mut insn);
    }
    if insn.mnemonic() == Mnemonic::Jmp && insn.op_kind(0) == OpKind::Memory && insn.memory_base() == Register::RIP {
        Some(insn.ip_rel_memory_address())
    } else {
        None
    }
}

fn is_immediate(kind: OpKind) -> bool {
    matches!(
        kind,
        OpKind::Immediate8
            | OpKind::Immediate16
            | OpKind::Immediate32
            | OpKind::Immediate64
            | OpKind::Immediate8to16
            | OpKind::Immediate8to32
            | OpKind::Immediate8to64
            | OpKind::Immediate32to64
    )
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Flow {
    Next,
    Call,
    Branch,
    Cond,
    Return,
    Other,
}

#[derive(Clone, Debug)]
pub struct Decoded {
    pub addr: u64,
    pub len: usize,
    pub bytes: Vec<u8>,
    pub text: String,
    pub flow: Flow,
    pub target: Option<u64>,
    pub next: u64,
}

/// Walk `bytes` from `start`. A proven instruction start inside a guessed
/// instruction ends the guess: those bytes are shown as `db` until the proven
/// start, then decoding continues there. `proven` maps a start address to its
/// length. `base` is the address of `bytes[0]`.
pub fn layout(
    bytes: &[u8],
    base: u64,
    start: u64,
    count: usize,
    bitness: u32,
    proven: &std::collections::HashMap<u64, u8>,
) -> Vec<Decoded> {
    let mut cursor = start;
    let mut out = Vec::new();
    let end = base.saturating_add(bytes.len() as u64);
    while out.len() < count && cursor < end {
        let off = (cursor - base) as usize;
        if off >= bytes.len() {
            break;
        }
        if let Some(&plen) = proven.get(&cursor) {
            let decoded = disassemble(&bytes[off..], cursor, 1, bitness);
            if let Some(insn) = decoded.into_iter().next() {
                if insn.len == plen as usize {
                    cursor = cursor.wrapping_add(insn.len as u64);
                    out.push(insn);
                    continue;
                }
            }
            let n = (plen as usize).min(bytes.len() - off).max(1);
            out.push(as_bytes(cursor, &bytes[off..off + n]));
            cursor = cursor.wrapping_add(n as u64);
            continue;
        }
        let decoded = disassemble(&bytes[off..], cursor, 1, bitness);
        let Some(insn) = decoded.into_iter().next() else {
            out.push(as_bytes(cursor, &bytes[off..off + 1]));
            cursor = cursor.wrapping_add(1);
            continue;
        };
        let insn_end = cursor.wrapping_add(insn.len as u64);
        if let Some(boundary) = proven_inside(cursor, insn_end, proven) {
            let n = (boundary - cursor) as usize;
            let n = n.min(bytes.len() - off).max(1);
            out.push(as_bytes(cursor, &bytes[off..off + n]));
            cursor = cursor.wrapping_add(n as u64);
            continue;
        }
        cursor = insn_end;
        out.push(insn);
    }
    out
}

fn proven_inside(after: u64, before: u64, proven: &std::collections::HashMap<u64, u8>) -> Option<u64> {
    proven.keys().copied().filter(|addr| *addr > after && *addr < before).min()
}

fn as_bytes(addr: u64, raw: &[u8]) -> Decoded {
    let text = raw.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join(" ");
    Decoded {
        addr,
        len: raw.len().max(1),
        bytes: raw.to_vec(),
        text: format!("db {text}"),
        flow: Flow::Other,
        target: None,
        next: addr.wrapping_add(raw.len().max(1) as u64),
    }
}

pub fn disassemble(bytes: &[u8], ip: u64, count: usize, bitness: u32) -> Vec<Decoded> {
    let mut decoder = Decoder::with_ip(bitness, bytes, ip, DecoderOptions::NONE);
    let mut formatter = IntelFormatter::new();
    let mut instr = Instruction::default();
    let mut out = Vec::new();
    for _ in 0..count {
        if !decoder.can_decode() {
            break;
        }
        decoder.decode_out(&mut instr);
        if instr.is_invalid() {
            break;
        }
        let mut text = String::new();
        formatter.format(&instr, &mut text);
        let flow = match instr.flow_control() {
            FlowControl::Call | FlowControl::IndirectCall => Flow::Call,
            FlowControl::UnconditionalBranch | FlowControl::IndirectBranch => Flow::Branch,
            FlowControl::ConditionalBranch => Flow::Cond,
            FlowControl::Return => Flow::Return,
            FlowControl::Next | FlowControl::Interrupt => Flow::Next,
            _ => Flow::Other,
        };
        let target = match instr.flow_control() {
            FlowControl::Call
            | FlowControl::ConditionalBranch
            | FlowControl::UnconditionalBranch => {
                let t = instr.near_branch_target();
                if t == 0 { None } else { Some(t) }
            }
            _ => None,
        };
        let len = instr.len();
        let start = instr.ip() as usize - ip as usize;
        let raw = if start + len <= bytes.len() {
            bytes[start..start + len].to_vec()
        } else {
            Vec::new()
        };
        let next = instr.next_ip();
        out.push(Decoded {
            addr: instr.ip(),
            len,
            bytes: raw,
            text,
            flow,
            target,
            next,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nop_and_ret() {
        let d = disassemble(&[0x90, 0xc3], 0x1000, 4, 64);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].text.to_ascii_lowercase(), "nop");
        assert_eq!(d[1].flow, Flow::Return);
        assert_eq!(d[0].next, 0x1001);
    }

    #[test]
    fn proven_start_splits_a_longer_guess() {
        // mov eax, 1 is five bytes. A start at the second byte must survive.
        let bytes = [0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3];
        let mut proven = std::collections::HashMap::new();
        proven.insert(0x1001, 1u8);
        let rows = layout(&bytes, 0x1000, 0x1000, 8, 64, &proven);
        assert!(rows.iter().any(|row| row.addr == 0x1001), "{rows:?}");
        assert!(
            rows.iter().all(|row| !(row.addr == 0x1000 && row.len == 5)),
            "{rows:?}"
        );
        assert_eq!(rows[0].addr, 0x1000);
        assert!(rows[0].text.starts_with("db "));
    }

    #[test]
    fn relative_dword_jump_table_lists_each_case() {
        // cmp edi, 2; ja +0x18; mov edi, edi; lea rdx, [rip+0xff2];
        // movsxd rax, [rdx+rdi*4]; add rax, rdx; jmp rax
        let code: &[u8] = &[
            0x83, 0xff, 0x02, 0x77, 0x18, 0x89, 0xff, 0x48, 0x8d, 0x15, 0xf2, 0x0f, 0x00, 0x00, 0x48, 0x63,
            0x04, 0xba, 0x48, 0x01, 0xd0, 0xff, 0xe0,
        ];
        let table = 0x2000u64;
        let rels = [0x1100i64 - 0x2000, 0x1200 - 0x2000, 0x1300 - 0x2000];
        let found = switches(code, 0x1000, &|addr, buf| {
            let slot = addr.wrapping_sub(table) / 4;
            let Some(rel) = rels.get(slot as usize) else {
                return false;
            };
            buf.copy_from_slice(&(*rel as i32).to_le_bytes());
            true
        });
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].at, 0x1015);
        assert_eq!(found[0].cases, vec![0x1100, 0x1200, 0x1300]);
        assert_eq!(found[0].default_target, Some(0x101d));
    }

    #[test]
    fn absolute_qword_jump_table_lists_each_case() {
        // gcc -O1 -fno-pie: cmp edi, 2; ja +0x10; mov edi, edi;
        // notrack jmp qword ptr [rdi*8+0x3000]
        let code: &[u8] = &[
            0x83, 0xff, 0x02, 0x77, 0x10, 0x89, 0xff, 0x3e, 0xff, 0x24, 0xfd, 0x00, 0x30, 0x00, 0x00,
        ];
        let slots = [0x1100u64, 0x1200, 0x1300];
        let found = switches(code, 0x1000, &|addr, buf| {
            let slot = addr.wrapping_sub(0x3000) / 8;
            let Some(target) = slots.get(slot as usize) else {
                return false;
            };
            buf.copy_from_slice(&target.to_le_bytes());
            true
        });
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].at, 0x1007);
        assert_eq!(found[0].cases, vec![0x1100, 0x1200, 0x1300]);
        assert_eq!(found[0].default_target, Some(0x1015));
    }
}
