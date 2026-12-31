use iced_x86::{
    ConditionCode, Decoder, DecoderOptions, FlowControl, Formatter, Instruction, InstructionInfoFactory, IntelFormatter,
    Mnemonic, OpAccess, OpKind, Register,
};
use std::collections::{BTreeMap, HashSet, VecDeque};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Switch {
    pub at: u64,
    pub cases: Vec<u64>,
    pub default_target: Option<u64>,
}

/// Jump tables. Three shapes:
/// a relative dword table (`lea`, `movsxd` scale 4, `add`, `jmp reg`),
/// an absolute qword table (`jmp qword ptr [index*8+table]`), and
/// a relative byte table (`lea`, `movzx` scale 1, `add`, `jmp reg`).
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
                match_switch(&recent, &instr, read).or_else(|| match_byte_switch(&recent, &instr, read))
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

/// `movzx` of a byte at `[base+index]`, added to the table, then `jmp reg`.
fn match_byte_switch(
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
    let movzx = recent.iter().rev().find(|insn| {
        insn.mnemonic() == Mnemonic::Movzx
            && insn.op_register(0).full_register() == dest
            && insn.op_kind(1) == OpKind::Memory
            && insn.memory_index_scale() == 1
            && insn.memory_base().full_register() == base_reg
    })?;
    let index = movzx.memory_index().full_register();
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
        let mut buf = [0u8; 1];
        if !read(table.wrapping_add(slot), &mut buf) {
            return None;
        }
        cases.push(table.wrapping_add(buf[0] as u64));
    }
    let default_target = recent
        .iter()
        .rev()
        .find(|insn| insn.mnemonic() == Mnemonic::Ja)
        .map(|insn| insn.near_branch_target())
        .filter(|target| *target != 0);
    Some(Switch { at: jmp.ip(), cases, default_target })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CascadeCase {
    pub value: u64,
    pub target: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Cascade {
    /// First compare or subtract of the chain.
    pub at: u64,
    pub cases: Vec<CascadeCase>,
    pub default_target: Option<u64>,
}

/// Cascaded comparisons. A chain compares one register or memory operand
/// against several immediates, each with an equality jump, or walks that
/// operand with `sub`/`dec` and an equality jump. A lone bound check before
/// a jump table is not a cascade. At least two equality cases are required.
pub fn cascades(bytes: &[u8], base: u64) -> Vec<Cascade> {
    let insns = decode_map(bytes, base);
    let end = base.saturating_add(bytes.len() as u64);
    let mut used = HashSet::new();
    let mut out = Vec::new();
    for &at in insns.keys() {
        if used.contains(&at) || out.len() >= 4096 {
            continue;
        }
        let found = match_cmp_cascade(&insns, at, base, end).or_else(|| match_sub_cascade(&insns, at, base, end));
        let Some((cascade, marks)) = found else {
            continue;
        };
        for addr in marks {
            used.insert(addr);
        }
        out.push(cascade);
    }
    out
}

fn decode_map(bytes: &[u8], base: u64) -> BTreeMap<u64, Instruction> {
    let mut decoder = Decoder::with_ip(64, bytes, base, DecoderOptions::NONE);
    let mut out = BTreeMap::new();
    let mut instr = Instruction::default();
    let end = base.saturating_add(bytes.len() as u64);
    while decoder.can_decode() && out.len() < 4_000_000 {
        let ip = decoder.ip();
        decoder.decode_out(&mut instr);
        if instr.is_invalid() || instr.len() == 0 {
            let next = ip.saturating_add(1);
            if next >= end {
                break;
            }
            let off = (next - base) as usize;
            if off >= bytes.len() {
                break;
            }
            decoder = Decoder::with_ip(64, &bytes[off..], next, DecoderOptions::NONE);
            continue;
        }
        out.insert(instr.ip(), instr);
    }
    out
}

fn insn_at(map: &BTreeMap<u64, Instruction>, mut addr: u64) -> Option<Instruction> {
    for _ in 0..8 {
        let insn = *map.get(&addr)?;
        if insn.mnemonic() == Mnemonic::Nop {
            addr = insn.next_ip();
            continue;
        }
        return Some(insn);
    }
    map.get(&addr).copied()
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Subject {
    Reg(Register),
    Mem {
        base: Register,
        index: Register,
        scale: u32,
        disp: u64,
    },
    Rip(u64),
}

fn cmp_subject(insn: &Instruction) -> Option<(Subject, u64)> {
    if insn.mnemonic() != Mnemonic::Cmp || !is_immediate(insn.op_kind(1)) {
        return None;
    }
    let value = insn.immediate(1);
    match insn.op_kind(0) {
        OpKind::Register => Some((Subject::Reg(insn.op_register(0).full_register()), value)),
        OpKind::Memory => Some((mem_subject(insn), value)),
        _ => None,
    }
}

fn mem_subject(insn: &Instruction) -> Subject {
    if insn.is_ip_rel_memory_operand() {
        Subject::Rip(insn.ip_rel_memory_address())
    } else {
        Subject::Mem {
            base: insn.memory_base().full_register(),
            index: insn.memory_index().full_register(),
            scale: insn.memory_index_scale(),
            disp: insn.memory_displacement64(),
        }
    }
}

fn in_range(addr: u64, base: u64, end: u64) -> bool {
    addr >= base && addr < end
}

fn is_cond_jump(insn: &Instruction) -> bool {
    insn.flow_control() == FlowControl::ConditionalBranch
}

fn match_cmp_cascade(
    map: &BTreeMap<u64, Instruction>,
    start: u64,
    base: u64,
    end: u64,
) -> Option<(Cascade, Vec<u64>)> {
    let first = insn_at(map, start)?;
    cmp_subject(&first)?;
    let mut cursor = start;
    let mut subject = None;
    let mut cases = Vec::new();
    let mut default_target = None;
    let mut marks = Vec::new();
    for _ in 0..128 {
        let Some(insn) = insn_at(map, cursor) else {
            break;
        };
        if let Some((found, value)) = cmp_subject(&insn) {
            if subject.is_some_and(|prev| prev != found) {
                break;
            }
            subject = Some(found);
            let jump = insn_at(map, insn.next_ip())?;
            if !is_cond_jump(&jump) {
                break;
            }
            marks.push(insn.ip());
            marks.push(jump.ip());
            match jump.condition_code() {
                ConditionCode::e => {
                    let target = jump.near_branch_target();
                    if !in_range(target, base, end) {
                        return None;
                    }
                    cases.push(CascadeCase { value, target });
                    cursor = jump.next_ip();
                }
                ConditionCode::ne => {
                    let body = jump.next_ip();
                    if !in_range(body, base, end) {
                        return None;
                    }
                    cases.push(CascadeCase { value, target: body });
                    cursor = jump.near_branch_target();
                }
                ConditionCode::a
                | ConditionCode::ae
                | ConditionCode::b
                | ConditionCode::be
                | ConditionCode::g
                | ConditionCode::ge
                | ConditionCode::l
                | ConditionCode::le => {
                    // A range split continues the same chain. With no equality
                    // case yet, this is only a bound check.
                    if cases.is_empty() {
                        return None;
                    }
                    let target = jump.near_branch_target();
                    if default_target.is_none() && in_range(target, base, end) {
                        default_target = Some(target);
                    }
                    cursor = jump.next_ip();
                }
                _ => break,
            }
            if cases.len() > 64 {
                break;
            }
            continue;
        }
        if insn.mnemonic() == Mnemonic::Jmp
            && matches!(
                insn.op_kind(0),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            let target = insn.near_branch_target();
            if in_range(target, base, end) {
                default_target = Some(target);
            }
            marks.push(insn.ip());
            break;
        }
        if cases.len() >= 2 && default_target.is_none() && in_range(insn.ip(), base, end) {
            default_target = Some(insn.ip());
        }
        break;
    }
    if cases.len() < 2 {
        return None;
    }
    Some((
        Cascade {
            at: start,
            cases,
            default_target,
        },
        marks,
    ))
}

fn match_sub_cascade(
    map: &BTreeMap<u64, Instruction>,
    start: u64,
    base: u64,
    end: u64,
) -> Option<(Cascade, Vec<u64>)> {
    let first = insn_at(map, start)?;
    if first.mnemonic() != Mnemonic::Sub
        || first.op_kind(0) != OpKind::Register
        || !is_immediate(first.op_kind(1))
    {
        return None;
    }
    let reg = first.op_register(0).full_register();
    let mut value = first.immediate(1);
    let mut cursor = first.next_ip();
    let mut cases = Vec::new();
    let mut default_target = None;
    let mut marks = vec![first.ip()];
    for _ in 0..128 {
        let jump = insn_at(map, cursor)?;
        if !is_cond_jump(&jump) {
            break;
        }
        marks.push(jump.ip());
        match jump.condition_code() {
            ConditionCode::e => {
                let target = jump.near_branch_target();
                if !in_range(target, base, end) {
                    return None;
                }
                cases.push(CascadeCase { value, target });
                cursor = jump.next_ip();
            }
            ConditionCode::b | ConditionCode::a | ConditionCode::be | ConditionCode::ae
            | ConditionCode::l | ConditionCode::g | ConditionCode::le | ConditionCode::ge => {
                if cases.is_empty() {
                    let target = jump.near_branch_target();
                    if in_range(target, base, end) {
                        default_target = Some(target);
                    }
                    cursor = jump.next_ip();
                    // The equality jump for this same value follows the bound check.
                    continue;
                }
                break;
            }
            _ => break,
        }
        let Some(step) = insn_at(map, cursor) else {
            break;
        };
        if step.mnemonic() == Mnemonic::Dec
            && step.op_kind(0) == OpKind::Register
            && step.op_register(0).full_register() == reg
        {
            value = value.wrapping_add(1);
            marks.push(step.ip());
            cursor = step.next_ip();
            continue;
        }
        if step.mnemonic() == Mnemonic::Sub
            && step.op_kind(0) == OpKind::Register
            && step.op_register(0).full_register() == reg
            && is_immediate(step.op_kind(1))
            && step.immediate(1) == 1
        {
            value = value.wrapping_add(1);
            marks.push(step.ip());
            cursor = step.next_ip();
            continue;
        }
        if step.mnemonic() == Mnemonic::Jmp
            && matches!(
                step.op_kind(0),
                OpKind::NearBranch16 | OpKind::NearBranch32 | OpKind::NearBranch64
            )
        {
            let target = step.near_branch_target();
            if in_range(target, base, end) {
                default_target = Some(target);
            }
            marks.push(step.ip());
        } else if cases.len() >= 2 && default_target.is_none() && in_range(step.ip(), base, end) {
            default_target = Some(step.ip());
        }
        break;
    }
    if cases.len() < 2 {
        return None;
    }
    Some((
        Cascade {
            at: start,
            cases,
            default_target,
        },
        marks,
    ))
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
    /// RIP-relative memory address, the usual x86_64 data reference.
    pub mem: Option<u64>,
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
        mem: None,
        next: addr.wrapping_add(raw.len().max(1) as u64),
    }
}

/// One sentence for the instruction at `ip`. `reg` reads a live register by its
/// Intel name. `name` turns an address into a symbol, or returns empty.
/// `mem` reads `len` bytes at an address. Extra lines list live operand values
/// and, for a conditional jump, whether the current flags take it.
pub fn explain(
    bytes: &[u8],
    ip: u64,
    reg: impl Fn(&str) -> Option<u64>,
    name: impl Fn(u64) -> String,
    mem: impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<String> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let mut instr = Instruction::default();
    decoder.decode_out(&mut instr);
    if instr.is_invalid() {
        return None;
    }
    let mut text = explain_instr(&instr, &reg, &name);
    if let Some(ops) = operand_line(&instr, &reg, &mem) {
        text.push('\n');
        text.push_str(&ops);
    }
    if let Some(jump) = jump_line(&instr, &reg) {
        text.push('\n');
        text.push_str(jump);
    }
    Some(text)
}

fn explain_instr(instr: &Instruction, reg: &impl Fn(&str) -> Option<u64>, name: &impl Fn(u64) -> String) -> String {
    let dest = op_text(instr, 0, reg);
    let src = op_text(instr, 1, reg);
    let mnem = instr.mnemonic();
    match mnem {
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd | Mnemonic::Lea => {
            becomes(instr, 0, &src, reg, mnem == Mnemonic::Lea)
        }
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::And | Mnemonic::Or | Mnemonic::Xor | Mnemonic::Shl | Mnemonic::Shr | Mnemonic::Sar => {
            arith(instr, mnem, reg)
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            let op = if mnem == Mnemonic::Inc { "+" } else { "-" };
            let name = op_reg_name(instr, 0);
            match (name.as_deref(), name.as_deref().and_then(reg)) {
                (Some(reg_name), Some(value)) => {
                    let next = if mnem == Mnemonic::Inc { value.wrapping_add(1) } else { value.wrapping_sub(1) };
                    format!("{reg_name} becomes {next:#x}")
                }
                (Some(reg_name), None) => format!("{reg_name} becomes {reg_name} {op} 1"),
                _ => format!("{dest} {op} 1"),
            }
        }
        Mnemonic::Cmp => format!("compares {dest} with {src}"),
        Mnemonic::Test => format!("tests {dest} and {src}"),
        Mnemonic::Push => format!("pushes {dest}"),
        Mnemonic::Pop => format!("pops into {dest}"),
        Mnemonic::Ret | Mnemonic::Retf => "returns".into(),
        Mnemonic::Nop => "does nothing".into(),
        Mnemonic::Call => call_text(instr, name, "calls"),
        Mnemonic::Jmp => call_text(instr, name, "jumps to"),
        Mnemonic::Je => cond_jump(instr, name, "equal"),
        Mnemonic::Jne => cond_jump(instr, name, "not equal"),
        Mnemonic::Ja => cond_jump(instr, name, "above"),
        Mnemonic::Jae => cond_jump(instr, name, "above or equal"),
        Mnemonic::Jb => cond_jump(instr, name, "below"),
        Mnemonic::Jbe => cond_jump(instr, name, "below or equal"),
        Mnemonic::Jg => cond_jump(instr, name, "greater"),
        Mnemonic::Jl => cond_jump(instr, name, "less"),
        Mnemonic::Js => cond_jump(instr, name, "sign"),
        _ => {
            let mut text = String::new();
            IntelFormatter::new().format(instr, &mut text);
            text
        }
    }
}

fn becomes(instr: &Instruction, dest_op: u32, src: &str, reg: &impl Fn(&str) -> Option<u64>, address: bool) -> String {
    let dest = op_reg_name(instr, dest_op).unwrap_or_else(|| op_text(instr, dest_op, reg));
    if address {
        if let Some(ea) = mem_addr(instr, reg) {
            return format!("{dest} becomes the address {ea:#x}");
        }
    }
    if let Some(imm) = op_imm(instr, 1) {
        return format!("{dest} becomes {imm:#x}");
    }
    if let Some(src_reg) = op_reg_name(instr, 1) {
        if let Some(value) = reg(&src_reg) {
            return format!("{dest} becomes {src_reg} = {value:#x}");
        }
        return format!("{dest} becomes {src_reg}");
    }
    if let Some(ea) = mem_addr(instr, reg) {
        return format!("{dest} becomes the value at {ea:#x}");
    }
    format!("{dest} becomes {src}")
}

fn arith(instr: &Instruction, mnem: Mnemonic, reg: &impl Fn(&str) -> Option<u64>) -> String {
    let (word, apply): (_, fn(u64, u64) -> u64) = match mnem {
        Mnemonic::Add => ("+", u64::wrapping_add),
        Mnemonic::Sub => ("-", u64::wrapping_sub),
        Mnemonic::And => ("&", |a, b| a & b),
        Mnemonic::Or => ("|", |a, b| a | b),
        Mnemonic::Xor => ("^", |a, b| a ^ b),
        Mnemonic::Shl => ("<<", |a, b| a.wrapping_shl(b as u32)),
        Mnemonic::Shr => (">>", |a, b| a.wrapping_shr(b as u32)),
        Mnemonic::Sar => (">>", |a, b| ((a as i64).wrapping_shr(b as u32)) as u64),
        _ => ("?", |a, _| a),
    };
    let dest = op_reg_name(instr, 0).unwrap_or_else(|| op_text(instr, 0, reg));
    let src = op_reg_name(instr, 1).unwrap_or_else(|| {
        op_imm(instr, 1).map(|imm| format!("{imm:#x}")).unwrap_or_else(|| op_text(instr, 1, reg))
    });
    let right = op_imm(instr, 1).or_else(|| op_reg_name(instr, 1).as_deref().and_then(reg));
    if let (Some(left), Some(right)) = (op_reg_name(instr, 0).as_deref().and_then(reg), right) {
        let value = apply(left, right);
        format!("{dest} becomes {dest} {word} {src} = {value:#x}")
    } else {
        format!("{dest} becomes {dest} {word} {src}")
    }
}

fn call_text(instr: &Instruction, name: &impl Fn(u64) -> String, verb: &str) -> String {
    let target = instr.near_branch_target();
    if target == 0 {
        return format!("{verb} an indirect target");
    }
    let called = name(target);
    if called.is_empty() {
        format!("{verb} {target:#x}")
    } else {
        format!("{verb} {called}")
    }
}

fn cond_jump(instr: &Instruction, name: &impl Fn(u64) -> String, when: &str) -> String {
    format!("{} if {when}", call_text(instr, name, "jumps to"))
}

fn operand_line(
    instr: &Instruction,
    reg: &impl Fn(&str) -> Option<u64>,
    mem: &impl Fn(u64, usize) -> Option<Vec<u8>>,
) -> Option<String> {
    let mut parts = Vec::new();
    let mut saw_mem = false;
    for i in 0..instr.op_count() {
        match instr.op_kind(i) {
            OpKind::Register => {
                let name = reg_name(instr.op_register(i));
                if let Some(value) = reg(&name) {
                    parts.push(format!("{name}={value:#x}"));
                }
            }
            OpKind::Memory if !saw_mem => {
                saw_mem = true;
                let Some(addr) = mem_addr(instr, reg) else { continue };
                if instr.mnemonic() == Mnemonic::Lea {
                    parts.push(format!("[{addr:#x}]"));
                    continue;
                }
                let size = instr.memory_size().size();
                if size == 0 {
                    parts.push(format!("[{addr:#x}]"));
                    continue;
                }
                match mem(addr, size) {
                    Some(bytes) if bytes.len() == size => {
                        parts.push(format!("[{addr:#x}]={}", mem_value(&bytes)));
                    }
                    _ => parts.push(format!("[{addr:#x}]")),
                }
            }
            _ => {}
        }
    }
    if parts.is_empty() {
        None
    } else {
        Some(parts.join(" "))
    }
}

fn mem_value(bytes: &[u8]) -> String {
    if bytes.len() <= 8 {
        let mut buf = [0u8; 8];
        buf[..bytes.len()].copy_from_slice(bytes);
        format!("{:#x}", u64::from_le_bytes(buf))
    } else {
        bytes.iter().map(|b| format!("{b:02x}")).collect::<Vec<_>>().join("")
    }
}

fn jump_line(instr: &Instruction, reg: &impl Fn(&str) -> Option<u64>) -> Option<&'static str> {
    let taken = jump_taken(instr, reg)?;
    Some(if taken { "jump is taken" } else { "jump is not taken" })
}

fn jump_taken(instr: &Instruction, reg: &impl Fn(&str) -> Option<u64>) -> Option<bool> {
    match instr.mnemonic() {
        Mnemonic::Jrcxz => return Some(reg("rcx")? == 0),
        Mnemonic::Jecxz => return Some(reg("ecx")? == 0),
        Mnemonic::Jcxz => return Some(reg("cx")? == 0),
        Mnemonic::Loop => return Some(reg("rcx")? != 1),
        Mnemonic::Loope => return Some(reg("rcx")? != 1 && flag(reg, "zf")?),
        Mnemonic::Loopne => return Some(reg("rcx")? != 1 && !flag(reg, "zf")?),
        _ => {}
    }
    if instr.flow_control() != FlowControl::ConditionalBranch {
        return None;
    }
    Some(match instr.condition_code() {
        ConditionCode::o => flag(reg, "of")?,
        ConditionCode::no => !flag(reg, "of")?,
        ConditionCode::b => flag(reg, "cf")?,
        ConditionCode::ae => !flag(reg, "cf")?,
        ConditionCode::e => flag(reg, "zf")?,
        ConditionCode::ne => !flag(reg, "zf")?,
        ConditionCode::be => flag(reg, "cf")? || flag(reg, "zf")?,
        ConditionCode::a => !flag(reg, "cf")? && !flag(reg, "zf")?,
        ConditionCode::s => flag(reg, "sf")?,
        ConditionCode::ns => !flag(reg, "sf")?,
        ConditionCode::p => flag(reg, "pf")?,
        ConditionCode::np => !flag(reg, "pf")?,
        ConditionCode::l => flag(reg, "sf")? != flag(reg, "of")?,
        ConditionCode::ge => flag(reg, "sf")? == flag(reg, "of")?,
        ConditionCode::le => flag(reg, "zf")? || flag(reg, "sf")? != flag(reg, "of")?,
        ConditionCode::g => !flag(reg, "zf")? && flag(reg, "sf")? == flag(reg, "of")?,
        ConditionCode::None => return None,
    })
}

fn flag(reg: &impl Fn(&str) -> Option<u64>, name: &str) -> Option<bool> {
    Some(reg(name)? != 0)
}

fn op_reg_name(instr: &Instruction, operand: u32) -> Option<String> {
    if operand >= instr.op_count() || instr.op_kind(operand) != OpKind::Register {
        return None;
    }
    Some(reg_name(instr.op_register(operand)))
}

fn op_imm(instr: &Instruction, operand: u32) -> Option<u64> {
    if operand >= instr.op_count() {
        return None;
    }
    Some(match instr.op_kind(operand) {
        OpKind::Immediate8 => instr.immediate8() as u64,
        OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => instr.immediate8() as i8 as i64 as u64,
        OpKind::Immediate16 => instr.immediate16() as u64,
        OpKind::Immediate32 => instr.immediate32() as u64,
        OpKind::Immediate32to64 => instr.immediate32() as i32 as i64 as u64,
        OpKind::Immediate64 => instr.immediate64(),
        _ => return None,
    })
}

fn op_text(instr: &Instruction, operand: u32, reg: &impl Fn(&str) -> Option<u64>) -> String {
    if operand >= instr.op_count() {
        return String::new();
    }
    if let Some(name) = op_reg_name(instr, operand) {
        return name;
    }
    if let Some(imm) = op_imm(instr, operand) {
        return format!("{imm:#x}");
    }
    if instr.op_kind(operand) == OpKind::Memory {
        if let Some(addr) = mem_addr(instr, reg) {
            return format!("[{addr:#x}]");
        }
    }
    let mut text = String::new();
    let _ = IntelFormatter::new().format_operand(instr, &mut text, operand);
    text
}

/// Memory spans this instruction reads or writes. Each pair is an address and a length.
/// `reg` supplies a live register. A missing register drops that span.
pub fn memory_accesses(bytes: &[u8], ip: u64, reg: impl Fn(&str) -> Option<u64>) -> Vec<(u64, u64)> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return Vec::new();
    }
    let mut instr = Instruction::default();
    decoder.decode_out(&mut instr);
    if instr.is_invalid() {
        return Vec::new();
    }
    let mut spans = Vec::new();
    let size = instr.memory_size().size() as u64;
    let width = if size == 0 { 1 } else { size };
    if (0..instr.op_count()).any(|i| instr.op_kind(i) == OpKind::Memory) {
        let addr = if instr.is_ip_rel_memory_operand() {
            Some(instr.ip_rel_memory_address())
        } else {
            mem_addr(&instr, &reg)
        };
        if let Some(addr) = addr {
            spans.push((addr, width));
        }
    }
    if instr.is_string_instruction() {
        let n = width;
        match instr.mnemonic() {
            Mnemonic::Movsb | Mnemonic::Movsw | Mnemonic::Movsd | Mnemonic::Movsq
            | Mnemonic::Cmpsb | Mnemonic::Cmpsw | Mnemonic::Cmpsd | Mnemonic::Cmpsq => {
                if let Some(rsi) = reg("rsi") {
                    spans.push((rsi, n));
                }
                if let Some(rdi) = reg("rdi") {
                    spans.push((rdi, n));
                }
            }
            Mnemonic::Lodsb | Mnemonic::Lodsw | Mnemonic::Lodsd | Mnemonic::Lodsq => {
                if let Some(rsi) = reg("rsi") {
                    spans.push((rsi, n));
                }
            }
            Mnemonic::Stosb | Mnemonic::Stosw | Mnemonic::Stosd | Mnemonic::Stosq
            | Mnemonic::Scasb | Mnemonic::Scasw | Mnemonic::Scasd | Mnemonic::Scasq => {
                if let Some(rdi) = reg("rdi") {
                    spans.push((rdi, n));
                }
            }
            _ => {}
        }
    }
    let stack = match instr.mnemonic() {
        Mnemonic::Push | Mnemonic::Pushfq | Mnemonic::Call => Some((true, 8u64)),
        Mnemonic::Pop | Mnemonic::Popfq | Mnemonic::Ret => Some((false, 8u64)),
        _ => None,
    };
    if let Some((push, n)) = stack {
        if let Some(rsp) = reg("rsp") {
            let addr = if push { rsp.wrapping_sub(n) } else { rsp };
            if !spans.iter().any(|&(at, len)| at == addr && len == n) {
                spans.push((addr, n));
            }
        }
    }
    spans
}

/// True when `[a, a+alen)` and `[b, b+blen)` share a byte.
pub fn ranges_overlap(a: u64, alen: u64, b: u64, blen: u64) -> bool {
    let a_end = a.saturating_add(alen.max(1));
    let b_end = b.saturating_add(blen.max(1));
    a < b_end && b < a_end
}

/// Effective address of the first memory operand. `reg` supplies a live register.
pub fn memory_address(bytes: &[u8], ip: u64, reg: impl Fn(&str) -> Option<u64>) -> Option<u64> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let mut instr = Instruction::default();
    decoder.decode_out(&mut instr);
    if instr.is_invalid() {
        return None;
    }
    if !(0..instr.op_count()).any(|i| instr.op_kind(i) == OpKind::Memory) {
        return None;
    }
    if instr.is_ip_rel_memory_operand() {
        return Some(instr.ip_rel_memory_address());
    }
    mem_addr(&instr, &reg)
}

/// Register that holds a `call` or `jmp` target, when the operand is a register.
pub fn register_target(bytes: &[u8], ip: u64) -> Option<String> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let mut instr = Instruction::default();
    decoder.decode_out(&mut instr);
    if instr.is_invalid() {
        return None;
    }
    match instr.flow_control() {
        FlowControl::IndirectCall | FlowControl::IndirectBranch
            if instr.op_count() > 0 && instr.op_kind(0) == OpKind::Register =>
        {
            Some(reg_name(instr.op_register(0).full_register()))
        }
        _ => None,
    }
}

/// True when a `call` or `jmp` reads its target from memory.
pub fn indirect_memory_branch(bytes: &[u8], ip: u64) -> bool {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return false;
    }
    let mut instr = Instruction::default();
    decoder.decode_out(&mut instr);
    if instr.is_invalid() {
        return false;
    }
    matches!(
        instr.flow_control(),
        FlowControl::IndirectCall | FlowControl::IndirectBranch
    ) && instr.op_count() > 0
        && instr.op_kind(0) == OpKind::Memory
}

/// Longest instruction that ends at `addr`. `bytes[0]` is `base`, and `addr` is past `base`.
pub fn previous_start(bytes: &[u8], base: u64, addr: u64) -> Option<u64> {
    if addr <= base {
        return None;
    }
    let max_back = 15.min((addr - base) as usize);
    for back in (1..=max_back).rev() {
        let start = addr - back as u64;
        let off = (start - base) as usize;
        if off >= bytes.len() {
            continue;
        }
        let Some(insn) = disassemble(&bytes[off..], start, 1, 64).into_iter().next() else {
            continue;
        };
        if insn.next == addr {
            return Some(start);
        }
    }
    None
}

fn mem_addr(instr: &Instruction, reg: &impl Fn(&str) -> Option<u64>) -> Option<u64> {
    let base = instr.memory_base();
    let index = instr.memory_index();
    let disp = instr.memory_displacement64();
    if instr.is_ip_rel_memory_operand() || base.is_ip() {
        return Some(instr.ip_rel_memory_address());
    }
    let mut addr = 0u64;
    let mut any = false;
    if base != Register::None {
        addr = reg(&reg_name(base))?;
        any = true;
    }
    if index != Register::None {
        let scale = instr.memory_index_scale() as u64;
        addr = addr.wrapping_add(reg(&reg_name(index))?.wrapping_mul(scale.max(1)));
        any = true;
    }
    if !any && disp == 0 {
        return None;
    }
    Some(addr.wrapping_add(disp))
}

fn reg_name(reg: Register) -> String {
    IntelFormatter::new().format_register(reg).to_ascii_lowercase()
}

/// Immediate operands and a non-zero memory displacement in the instruction at `ip`.
pub fn constants(bytes: &[u8], ip: u64) -> Vec<u64> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return Vec::new();
    }
    let mut instr = Instruction::default();
    decoder.decode_out(&mut instr);
    if instr.is_invalid() {
        return Vec::new();
    }
    let mut out = Vec::new();
    for i in 0..instr.op_count() {
        if let Some(imm) = op_imm(&instr, i) {
            out.push(imm);
        }
    }
    if (0..instr.op_count()).any(|i| instr.op_kind(i) == OpKind::Memory) {
        let disp = instr.memory_displacement64();
        if disp != 0 {
            out.push(disp);
        }
    }
    out
}

pub struct LoopSpan {
    pub at: u64,
    pub target: u64,
    /// First address the branch can return to.
    pub start: u64,
    /// Address after the branch instruction.
    pub end: u64,
}

/// Backward conditional branches. The span runs from the target through the branch.
pub fn backward_loops(bytes: &[u8], ip: u64) -> Vec<LoopSpan> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut instr = Instruction::default();
    let mut out = Vec::new();
    while decoder.can_decode() && out.len() < 64 {
        decoder.decode_out(&mut instr);
        if instr.is_invalid() {
            break;
        }
        if instr.flow_control() == FlowControl::ConditionalBranch {
            let target = instr.near_branch_target();
            if target != 0 && target < instr.ip() {
                out.push(LoopSpan {
                    at: instr.ip(),
                    target,
                    start: target,
                    end: instr.next_ip(),
                });
            }
        }
    }
    out
}

/// One register or memory slot that a loop updates by a constant.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LoopVar {
    pub loc: String,
    pub step: i64,
}

/// A closed loop inside one procedure. `end` is the last instruction address.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FoundLoop {
    pub start: u64,
    pub end: u64,
    pub depth: u32,
    pub parent: Option<u64>,
    pub var: Option<LoopVar>,
}

const MAX_FOUND_LOOPS: usize = 4096;
const MAX_LOOP_SPAN: usize = 8192;
const MAX_LOOP_PATHS: usize = 64;

/// Loops inside each procedure. A loop is a closed instruction range whose
/// last reachable jump returns to the first address, with one entry from
/// outside and any number of exits. `starts` are extra procedure entries.
/// A nested loop lies strictly inside its parent. The variable is blank
/// when no location steps by the same constant on every path back.
pub fn loops(bytes: &[u8], base: u64, starts: &[u64]) -> Vec<FoundLoop> {
    let map = decode_map(bytes, base);
    if map.is_empty() {
        return Vec::new();
    }
    let end = base.saturating_add(bytes.len() as u64);
    let procs = procedure_starts(&map, base, end, starts);
    let graph = LoopGraph::build(&map);
    let mut headers: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for insn in map.values() {
        if let Some(target) = direct_jump_target(insn) {
            if target <= insn.ip() && map.contains_key(&target) {
                headers.entry(target).or_default().push(insn.ip());
            }
        }
    }
    let mut found = Vec::new();
    for (start, latches) in headers {
        if found.len() >= MAX_FOUND_LOOPS {
            break;
        }
        let Some(closed) = close_loop(&map, &graph, start, &latches, &procs) else {
            continue;
        };
        found.push(closed);
    }
    found.sort_by_key(|item| (item.start, item.end));
    found.dedup_by_key(|item| item.start);
    nest_loops(&mut found);
    let snapshot = found.clone();
    for item in &mut found {
        item.var = infer_loop_var(&map, item, &snapshot);
    }
    found.sort_by_key(|item| item.start);
    found
}

fn procedure_starts(map: &BTreeMap<u64, Instruction>, base: u64, end: u64, extra: &[u64]) -> Vec<u64> {
    let mut starts = vec![base];
    for &addr in extra {
        if addr >= base && addr < end && map.contains_key(&addr) {
            starts.push(addr);
        }
    }
    for insn in map.values() {
        if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            let target = insn.near_branch_target();
            if target >= base && target < end && map.contains_key(&target) {
                starts.push(target);
            }
        }
    }
    starts.sort_unstable();
    starts.dedup();
    starts
}

fn procedure_of(addr: u64, starts: &[u64]) -> u64 {
    match starts.binary_search(&addr) {
        Ok(_) => addr,
        Err(0) => addr,
        Err(index) => starts[index - 1],
    }
}

struct LoopGraph {
    preds: BTreeMap<u64, Vec<u64>>,
    calls: BTreeMap<u64, Vec<u64>>,
}

impl LoopGraph {
    fn build(map: &BTreeMap<u64, Instruction>) -> Self {
        let mut preds: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        let mut calls: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
        for insn in map.values() {
            let from = insn.ip();
            if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
                let target = insn.near_branch_target();
                if target != 0 && map.contains_key(&target) {
                    calls.entry(target).or_default().push(from);
                }
            }
            for next in insn_successors(insn) {
                if map.contains_key(&next) {
                    preds.entry(next).or_default().push(from);
                }
            }
        }
        Self { preds, calls }
    }
}

fn direct_jump_target(insn: &Instruction) -> Option<u64> {
    match insn.flow_control() {
        FlowControl::ConditionalBranch | FlowControl::UnconditionalBranch => {
            let target = insn.near_branch_target();
            if target == 0 { None } else { Some(target) }
        }
        _ => None,
    }
}

fn insn_successors(insn: &Instruction) -> Vec<u64> {
    match insn.flow_control() {
        FlowControl::UnconditionalBranch => direct_jump_target(insn).into_iter().collect(),
        FlowControl::ConditionalBranch => {
            let mut out = vec![insn.next_ip()];
            if let Some(target) = direct_jump_target(insn) {
                if target != insn.next_ip() {
                    out.push(target);
                }
            }
            out
        }
        FlowControl::IndirectBranch | FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt => Vec::new(),
        _ => vec![insn.next_ip()],
    }
}

fn close_loop(
    map: &BTreeMap<u64, Instruction>,
    graph: &LoopGraph,
    start: u64,
    latches: &[u64],
    procs: &[u64],
) -> Option<FoundLoop> {
    let proc = procedure_of(start, procs);
    let mut reachable_latches: Vec<u64> = latches
        .iter()
        .copied()
        .filter(|latch| *latch >= start && procedure_of(*latch, procs) == proc)
        .collect();
    reachable_latches.sort_unstable();
    reachable_latches.dedup();
    // The closed range ends at the last latch that the header can still reach.
    let mut end = None;
    for latch in reachable_latches.iter().rev().copied() {
        if span_len(map, start, latch) > MAX_LOOP_SPAN {
            continue;
        }
        if last_return_jump(map, start, latch) == Some(latch) {
            end = Some(latch);
            break;
        }
    }
    let end = end?;
    if !one_entry(map, graph, start, end, procs) {
        return None;
    }
    if !range_stays_in_procedure(start, end, proc, procs) {
        return None;
    }
    Some(FoundLoop {
        start,
        end,
        depth: 1,
        parent: None,
        var: None,
    })
}

fn span_len(map: &BTreeMap<u64, Instruction>, start: u64, end: u64) -> usize {
    map.range(start..=end).count()
}

fn last_return_jump(map: &BTreeMap<u64, Instruction>, start: u64, end: u64) -> Option<u64> {
    let mut last = None;
    let mut seen = HashSet::new();
    let mut queue = VecDeque::new();
    queue.push_back(start);
    while let Some(addr) = queue.pop_front() {
        if !seen.insert(addr) {
            continue;
        }
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        if direct_jump_target(insn) == Some(start) && addr >= start && addr <= end {
            last = Some(last.map_or(addr, |have: u64| have.max(addr)));
        }
        for next in insn_successors(insn) {
            if next == start {
                continue;
            }
            if next >= start && next <= end && map.contains_key(&next) {
                queue.push_back(next);
            }
        }
    }
    last
}

fn one_entry(map: &BTreeMap<u64, Instruction>, graph: &LoopGraph, start: u64, end: u64, procs: &[u64]) -> bool {
    let mut entered = procedure_of(start, procs) == start;
    if let Some(froms) = graph.calls.get(&start) {
        if froms.iter().any(|from| *from < start || *from > end) {
            entered = true;
        }
    }
    if let Some(froms) = graph.preds.get(&start) {
        if froms.iter().any(|from| *from < start || *from > end) {
            entered = true;
        }
    }
    for (addr, _) in map.range(start..=end) {
        if *addr == start {
            continue;
        }
        if let Some(froms) = graph.preds.get(addr) {
            if froms.iter().any(|from| *from < start || *from > end) {
                return false;
            }
        }
        if let Some(froms) = graph.calls.get(addr) {
            if froms.iter().any(|from| *from < start || *from > end) {
                return false;
            }
        }
    }
    entered
}

fn range_stays_in_procedure(start: u64, end: u64, proc: u64, procs: &[u64]) -> bool {
    let next = procs.partition_point(|item| *item <= proc);
    procs.get(next).is_none_or(|item| *item > end) && procedure_of(start, procs) == proc && procedure_of(end, procs) == proc
}

fn nest_loops(found: &mut [FoundLoop]) {
    let spans: Vec<(u64, u64)> = found.iter().map(|item| (item.start, item.end)).collect();
    let mut order: Vec<usize> = (0..found.len()).collect();
    order.sort_by_key(|&i| std::cmp::Reverse(spans[i].1.saturating_sub(spans[i].0)));
    let mut depth = vec![1u32; found.len()];
    let mut parent = vec![None; found.len()];
    for &i in &order {
        let (start, end) = spans[i];
        let mut best: Option<(usize, u64)> = None;
        for (j, &(outer_start, outer_end)) in spans.iter().enumerate() {
            if i == j {
                continue;
            }
            if outer_start < start && end < outer_end {
                let width = outer_end.saturating_sub(outer_start);
                if best.is_none_or(|(_, have)| width < have) {
                    best = Some((j, width));
                }
            }
        }
        if let Some((j, _)) = best {
            parent[i] = Some(spans[j].0);
            depth[i] = depth[j].saturating_add(1);
        }
    }
    for (i, item) in found.iter_mut().enumerate() {
        item.depth = depth[i];
        item.parent = parent[i];
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum LoopLoc {
    Reg(Register),
    Mem {
        base: Register,
        index: Register,
        scale: u32,
        disp: u64,
        rip: Option<u64>,
    },
}

fn infer_loop_var(map: &BTreeMap<u64, Instruction>, item: &FoundLoop, all: &[FoundLoop]) -> Option<LoopVar> {
    let nested: Vec<&FoundLoop> = all
        .iter()
        .filter(|other| item.start < other.start && other.end < item.end)
        .collect();
    let mut opaque: HashSet<LoopLoc> = HashSet::new();
    for inner in &nested {
        for (_, insn) in map.range(inner.start..=inner.end) {
            for loc in written_locs(insn) {
                opaque.insert(loc);
            }
        }
    }
    let mut paths = Vec::new();
    let mut steps = 0usize;
    walk_loop_paths(
        map,
        item,
        &nested,
        item.start,
        &mut BTreeMap::new(),
        &mut HashSet::new(),
        &mut paths,
        &mut steps,
    );
    if paths.is_empty() || paths.len() > MAX_LOOP_PATHS {
        return None;
    }
    let mut agreed: Option<(LoopLoc, i64)> = None;
    let mut conflict = false;
    let first = &paths[0];
    for (loc, step) in first {
        if opaque.contains(loc) {
            continue;
        }
        let Some(step) = step else {
            continue;
        };
        if *step == 0 {
            continue;
        }
        if !paths.iter().all(|path| path.get(loc) == Some(&Some(*step))) {
            continue;
        }
        if !slot_stable(map, item, loc) {
            continue;
        }
        if agreed.is_some() {
            // Prefer the location compared beside a latch.
            if latch_compares(map, item, loc) && agreed.as_ref().is_some_and(|(have, _)| !latch_compares(map, item, have)) {
                agreed = Some((loc.clone(), *step));
                conflict = false;
            } else if latch_compares(map, item, loc) == agreed.as_ref().is_some_and(|(have, _)| latch_compares(map, item, have)) {
                conflict = true;
            }
        } else {
            agreed = Some((loc.clone(), *step));
        }
    }
    if conflict {
        return None;
    }
    let (loc, step) = agreed?;
    Some(LoopVar {
        loc: loc_text(&loc),
        step,
    })
}

fn walk_loop_paths(
    map: &BTreeMap<u64, Instruction>,
    item: &FoundLoop,
    nested: &[&FoundLoop],
    addr: u64,
    state: &mut BTreeMap<LoopLoc, Option<i64>>,
    path: &mut HashSet<u64>,
    out: &mut Vec<BTreeMap<LoopLoc, Option<i64>>>,
    steps: &mut usize,
) {
    if out.len() >= MAX_LOOP_PATHS || *steps > 20_000 {
        return;
    }
    *steps += 1;
    if let Some(inner) = nested.iter().find(|inner| inner.start == addr) {
        for exit in nested_exits(map, inner) {
            if exit == item.start {
                out.push(state.clone());
                continue;
            }
            if exit >= item.start && exit <= item.end {
                walk_loop_paths(map, item, nested, exit, state, path, out, steps);
            }
        }
        return;
    }
    if !path.insert(addr) {
        return;
    }
    let Some(insn) = map.get(&addr) else {
        path.remove(&addr);
        return;
    };
    apply_insn(insn, state);
    if direct_jump_target(insn) == Some(item.start) {
        out.push(state.clone());
    }
    for next in insn_successors(insn) {
        if next == item.start {
            if direct_jump_target(insn) != Some(item.start) {
                out.push(state.clone());
            }
            continue;
        }
        if next >= item.start && next <= item.end && map.contains_key(&next) {
            let mut next_state = state.clone();
            walk_loop_paths(map, item, nested, next, &mut next_state, path, out, steps);
        }
    }
    path.remove(&addr);
}

fn nested_exits(map: &BTreeMap<u64, Instruction>, inner: &FoundLoop) -> Vec<u64> {
    let mut exits = Vec::new();
    for (_, insn) in map.range(inner.start..=inner.end) {
        for next in insn_successors(insn) {
            if next < inner.start || next > inner.end {
                exits.push(next);
            }
        }
    }
    exits.sort_unstable();
    exits.dedup();
    exits
}

fn apply_insn(insn: &Instruction, state: &mut BTreeMap<LoopLoc, Option<i64>>) {
    if let Some((loc, step)) = constant_step(insn) {
        match state.get(&loc) {
            Some(None) => {}
            Some(Some(have)) => {
                state.insert(loc, Some(have.saturating_add(step)));
            }
            None => {
                state.insert(loc, Some(step));
            }
        }
        return;
    }
    for loc in written_locs(insn) {
        state.insert(loc, None);
    }
}

fn constant_step(insn: &Instruction) -> Option<(LoopLoc, i64)> {
    match insn.mnemonic() {
        Mnemonic::Inc => dest_loc(insn).map(|loc| (loc, 1)),
        Mnemonic::Dec => dest_loc(insn).map(|loc| (loc, -1)),
        Mnemonic::Add if is_immediate(insn.op_kind(1)) => dest_loc(insn).map(|loc| (loc, imm_signed(insn, 1))),
        Mnemonic::Sub if is_immediate(insn.op_kind(1)) => dest_loc(insn).map(|loc| (loc, imm_signed(insn, 1).saturating_neg())),
        Mnemonic::Lea => lea_step(insn),
        _ => None,
    }
}

fn lea_step(insn: &Instruction) -> Option<(LoopLoc, i64)> {
    if insn.op_kind(0) != OpKind::Register || insn.op_kind(1) != OpKind::Memory {
        return None;
    }
    if insn.memory_index() != Register::None {
        return None;
    }
    let dest = insn.op_register(0).full_register();
    let base = insn.memory_base().full_register();
    if dest == Register::None || dest != base {
        return None;
    }
    let disp = insn.memory_displacement64() as i64;
    if disp == 0 {
        return None;
    }
    Some((LoopLoc::Reg(dest), disp))
}

fn dest_loc(insn: &Instruction) -> Option<LoopLoc> {
    match insn.op_kind(0) {
        OpKind::Register => {
            let reg = insn.op_register(0).full_register();
            if reg == Register::None { None } else { Some(LoopLoc::Reg(reg)) }
        }
        OpKind::Memory => Some(mem_loc(insn)),
        _ => None,
    }
}

fn mem_loc(insn: &Instruction) -> LoopLoc {
    if insn.is_ip_rel_memory_operand() {
        LoopLoc::Mem {
            base: Register::None,
            index: Register::None,
            scale: 1,
            disp: 0,
            rip: Some(insn.ip_rel_memory_address()),
        }
    } else {
        LoopLoc::Mem {
            base: insn.memory_base().full_register(),
            index: insn.memory_index().full_register(),
            scale: insn.memory_index_scale(),
            disp: insn.memory_displacement64(),
            rip: None,
        }
    }
}

fn loc_text(loc: &LoopLoc) -> String {
    match loc {
        LoopLoc::Reg(reg) => reg_name(*reg),
        LoopLoc::Mem { rip: Some(addr), .. } => format!("[{addr:#x}]"),
        LoopLoc::Mem { base, index, scale, disp, rip: None } => {
            let mut text = String::from("[");
            let mut any = false;
            if *base != Register::None {
                text.push_str(&reg_name(*base));
                any = true;
            }
            if *index != Register::None {
                if any {
                    text.push('+');
                }
                text.push_str(&reg_name(*index));
                if *scale > 1 {
                    text.push_str(&format!("*{scale}"));
                }
                any = true;
            }
            let disp = *disp as i64;
            if disp != 0 || !any {
                if any {
                    if disp < 0 {
                        text.push_str(&format!("{disp}"));
                    } else {
                        text.push_str(&format!("+{disp}"));
                    }
                } else {
                    text.push_str(&format!("{disp}"));
                }
            }
            text.push(']');
            text
        }
    }
}

fn written_locs(insn: &Instruction) -> Vec<LoopLoc> {
    let mut out = Vec::new();
    if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
        for reg in [
            Register::RAX,
            Register::RCX,
            Register::RDX,
            Register::RSI,
            Register::RDI,
            Register::R8,
            Register::R9,
            Register::R10,
            Register::R11,
        ] {
            out.push(LoopLoc::Reg(reg));
        }
        return out;
    }
    match insn.mnemonic() {
        Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Nop | Mnemonic::Pause | Mnemonic::Jmp
        | Mnemonic::Ret | Mnemonic::Leave | Mnemonic::Endbr64 => return out,
        _ => {}
    }
    if insn.flow_control() == FlowControl::ConditionalBranch || insn.flow_control() == FlowControl::UnconditionalBranch {
        return out;
    }
    if let Some(loc) = dest_loc(insn) {
        // Compare-style reads of a destination are already skipped. A destination that
        // is also a source still counts as a write when the mnemonic is not a pure read.
        if writes_destination(insn) {
            out.push(loc);
        }
    }
    out
}

fn writes_destination(insn: &Instruction) -> bool {
    !matches!(
        insn.mnemonic(),
        Mnemonic::Cmp
            | Mnemonic::Test
            | Mnemonic::Push
            | Mnemonic::Bt
            | Mnemonic::Nop
            | Mnemonic::Pause
            | Mnemonic::Jmp
            | Mnemonic::Ret
    )
}

fn slot_stable(map: &BTreeMap<u64, Instruction>, item: &FoundLoop, loc: &LoopLoc) -> bool {
    let LoopLoc::Mem { base, index, rip, .. } = loc else {
        return true;
    };
    if rip.is_some() {
        return true;
    }
    for (_, insn) in map.range(item.start..=item.end) {
        let written = written_locs(insn);
        if *base != Register::None && written.iter().any(|item| item == &LoopLoc::Reg(base.full_register())) {
            return false;
        }
        if *index != Register::None && written.iter().any(|item| item == &LoopLoc::Reg(index.full_register())) {
            return false;
        }
    }
    true
}

fn latch_compares(map: &BTreeMap<u64, Instruction>, item: &FoundLoop, loc: &LoopLoc) -> bool {
    let Some(latch) = map.get(&item.end) else {
        return false;
    };
    // The compare is usually the instruction before the latch, or the latch itself for LOOP.
    let mut addrs = vec![item.end];
    if let Some(prev) = map.range(item.start..item.end).next_back() {
        addrs.push(*prev.0);
    }
    let _ = latch;
    for addr in addrs {
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        if !matches!(insn.mnemonic(), Mnemonic::Cmp | Mnemonic::Test) {
            continue;
        }
        if dest_loc(insn).as_ref() == Some(loc) {
            return true;
        }
        if insn.op_count() > 1 && insn.op_kind(1) == OpKind::Register {
            if loc == &LoopLoc::Reg(insn.op_register(1).full_register()) {
                return true;
            }
        }
        if insn.op_count() > 1 && insn.op_kind(1) == OpKind::Memory && loc == &mem_loc(insn) {
            return true;
        }
    }
    false
}

fn imm_signed(insn: &Instruction, operand: u32) -> i64 {
    let raw = insn.immediate(operand);
    match insn.op_kind(operand) {
        OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => raw as i8 as i64,
        OpKind::Immediate16 => raw as i16 as i64,
        OpKind::Immediate32 | OpKind::Immediate32to64 => raw as i32 as i64,
        _ => raw as i64,
    }
}

/// A string instruction with a repeat prefix. One single step finishes one
/// element and leaves the instruction pointer on that same instruction while
/// the count is still running. `rep ret` and `pause` are not string instructions.
pub fn repeated_string(bytes: &[u8], ip: u64, bitness: u32) -> bool {
    let mut decoder = Decoder::with_ip(bitness, bytes, ip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return false;
    }
    let instr = decoder.decode();
    if instr.is_invalid() || !instr.is_string_instruction() {
        return false;
    }
    instr.has_rep_prefix() || instr.has_repe_prefix() || instr.has_repne_prefix()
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
            // Mark one byte and decode again from the next. The decoder may
            // have consumed a following valid byte as part of the bad opcode.
            let start = match (instr.ip() as usize).checked_sub(ip as usize) {
                Some(start) if start < bytes.len() => start,
                _ => break,
            };
            let raw = vec![bytes[start]];
            out.push(Decoded {
                addr: instr.ip(),
                len: 1,
                bytes: raw,
                text: format!("db {:02x}", bytes[start]),
                flow: Flow::Other,
                target: None,
                mem: None,
                next: instr.ip().wrapping_add(1),
            });
            if decoder.set_position(start + 1).is_err() {
                break;
            }
            decoder.set_ip(instr.ip().wrapping_add(1));
            continue;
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
        let mem = if instr.is_ip_rel_memory_operand() {
            Some(instr.ip_rel_memory_address())
        } else {
            None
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
            mem,
            next,
        });
    }
    out
}

/// GPR families 0..15 that this instruction writes, and whether it changes flags.
/// `None` when the bytes are not one valid instruction.
pub fn insn_side_effects(bytes: &[u8], ip: u64) -> Option<(u16, bool)> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    if !decoder.can_decode() {
        return None;
    }
    let mut instr = Instruction::default();
    decoder.decode_out(&mut instr);
    if instr.is_invalid() || instr.len() == 0 {
        return None;
    }
    let mut factory = InstructionInfoFactory::new();
    let info = factory.info(&instr);
    let mut written = 0u16;
    for used in info.used_registers() {
        if !matches!(
            used.access(),
            OpAccess::Write | OpAccess::CondWrite | OpAccess::ReadWrite | OpAccess::ReadCondWrite
        ) {
            continue;
        }
        if let Some(index) = gpr_family(used.register()) {
            written |= 1 << index;
        }
    }
    Some((written, instr.rflags_modified() != 0))
}

fn gpr_family(reg: Register) -> Option<u8> {
    if !reg.is_gpr() {
        return None;
    }
    Some(match reg.full_register32() {
        Register::EAX => 0,
        Register::ECX => 1,
        Register::EDX => 2,
        Register::EBX => 3,
        Register::ESP => 4,
        Register::EBP => 5,
        Register::ESI => 6,
        Register::EDI => 7,
        Register::R8D => 8,
        Register::R9D => 9,
        Register::R10D => 10,
        Register::R11D => 11,
        Register::R12D => 12,
        Register::R13D => 13,
        Register::R14D => 14,
        Register::R15D => 15,
        _ => return None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backward_jne_reports_the_span_through_the_branch() {
        // dec ecx; jne dec
        let bytes = [0xff, 0xc9, 0x75, 0xfc];
        let found = backward_loops(&bytes, 0x1000);
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].at, 0x1002);
        assert_eq!(found[0].target, 0x1000);
        assert_eq!(found[0].start, 0x1000);
        assert_eq!(found[0].end, 0x1004);
    }

    #[test]
    fn nested_counted_loops_report_depth_and_steps() {
        // xor ecx,ecx; 1: xor edx,edx; 2: add edx,1; cmp edx,3; jl 2; add ecx,2; cmp ecx,6; jl 1; ret
        let code: &[u8] = &[
            0x31, 0xc9, 0x31, 0xd2, 0x83, 0xc2, 0x01, 0x83, 0xfa, 0x03, 0x7c, 0xf8, 0x83, 0xc1, 0x02, 0x83,
            0xf9, 0x06, 0x7c, 0xee, 0xc3,
        ];
        let found = loops(code, 0x1000, &[]);
        assert_eq!(found.len(), 2, "{found:?}");
        let outer = found.iter().find(|item| item.depth == 1).expect("outer");
        let inner = found.iter().find(|item| item.depth == 2).expect("inner");
        assert_eq!(outer.start, 0x1002);
        assert_eq!(inner.start, 0x1004);
        assert_eq!(inner.parent, Some(outer.start));
        assert_eq!(outer.var.as_ref().map(|var| (var.loc.as_str(), var.step)), Some(("rcx", 2)));
        assert_eq!(inner.var.as_ref().map(|var| (var.loc.as_str(), var.step)), Some(("rdx", 1)));
    }

    #[test]
    fn lone_countdown_loop_stays_depth_one() {
        // dec ecx; jne dec
        let found = loops(&[0xff, 0xc9, 0x75, 0xfc], 0x1000, &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].depth, 1);
        assert_eq!(found[0].start, 0x1000);
        assert_eq!(found[0].var.as_ref().map(|var| (var.loc.as_str(), var.step)), Some(("rcx", -1)));
    }

    #[test]
    fn forward_branch_is_not_a_loop() {
        // cmp eax,1; je +1; nop; ret
        let found = loops(&[0x83, 0xf8, 0x01, 0x74, 0x01, 0x90, 0xc3], 0x1000, &[]);
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn second_entry_is_not_one_loop() {
        // jmp inside; start: dec ecx; inside: nop; jne start
        let found = loops(&[0xeb, 0x02, 0xff, 0xc9, 0x90, 0x75, 0xfb], 0x1000, &[]);
        assert!(found.is_empty(), "{found:?}");
    }

    #[test]
    fn register_step_that_is_not_constant_leaves_the_variable_blank() {
        // add ecx, edx; jne start
        let found = loops(&[0x01, 0xd1, 0x75, 0xfc], 0x1000, &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(found[0].var.is_none(), "{found:?}");
    }

    #[test]
    fn memory_slot_step_is_reported() {
        // add dword [rbp-4], 1; cmp dword [rbp-4], 4; jl start
        let code: &[u8] = &[0x83, 0x45, 0xfc, 0x01, 0x83, 0x7d, 0xfc, 0x04, 0x7c, 0xf6];
        let found = loops(code, 0x1000, &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        let var = found[0].var.as_ref().expect("memory step");
        assert_eq!(var.step, 1);
        assert!(var.loc.contains("rbp"), "{var:?}");
    }

    #[test]
    fn unconditional_backward_jump_is_a_loop() {
        // pause; jmp pause
        let found = loops(&[0xf3, 0x90, 0xeb, 0xfc], 0x1000, &[]);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].start, 0x1000);
        assert!(found[0].var.is_none(), "{found:?}");
    }

    #[test]
    fn intel_text_of_the_forms_main_uses() {
        fn show(bytes: &[u8]) -> String {
            disassemble(bytes, 0x1000, 1, 64)
                .first()
                .map(|row| row.text.clone())
                .unwrap_or_default()
        }
        assert_eq!(show(&[0xf3, 0x0f, 0x1e, 0xfa]), "endbr64");
        assert_eq!(show(&[0x48, 0x83, 0xec, 0x10]), "sub rsp,10h");
        assert_eq!(show(&[0x31, 0xc0]), "xor eax,eax");
        assert_eq!(show(&[0xb9, 0x00, 0x00, 0x00, 0x00]), "mov ecx,0");
        assert_eq!(show(&[0x90]), "nop");
        assert_eq!(show(&[0x55]), "push rbp");
        assert_eq!(show(&[0x48, 0x89, 0xe5]), "mov rbp,rsp");
        assert_eq!(show(&[0x48, 0x8d, 0x45, 0xf0]), "lea rax,[rbp-10h]");
        assert_eq!(
            show(&[0x64, 0x48, 0x8b, 0x04, 0x25, 0x28, 0x00, 0x00, 0x00]),
            "mov rax,fs:[28h]"
        );
        assert_eq!(show(&[0xbf, 0x20, 0x4e, 0x00, 0x00]), "mov edi,4E20h");
        assert_eq!(show(&[0xe9, 0x00, 0x00, 0x00, 0x00]), "jmp 0000000000001005h");
        assert_eq!(show(&[0x48, 0x89, 0x45, 0xf8]), "mov [rbp-8],rax");
        assert_eq!(show(&[0xe8, 0x00, 0x00, 0x00, 0x00]), "call 0000000000001005h");
        assert_eq!(show(&[0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00]), "lea rax,[1007h]");
        assert_eq!(show(&[0x48, 0x89, 0x05, 0x00, 0x00, 0x00, 0x00]), "mov [1007h],rax");
    }

    #[test]
    fn previous_start_finds_the_instruction_that_ends_here() {
        // nop; call $+5; ret  — 90, E8 00 00 00 00, C3
        let bytes = [0x90, 0xe8, 0x00, 0x00, 0x00, 0x00, 0xc3];
        assert_eq!(previous_start(&bytes, 0x1000, 0x1001), Some(0x1000));
        assert_eq!(previous_start(&bytes[1..], 0x1001, 0x1006), Some(0x1001));
        assert_eq!(previous_start(&bytes, 0x1000, 0x1000), None);
    }

    #[test]
    fn memory_and_register_follow_targets() {
        let lea = [0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(memory_address(&lea, 0x1000, |_| None), Some(0x1007));
        let load = [0x48, 0x8b, 0x45, 0xf8]; // mov rax, [rbp-8]
        assert_eq!(memory_address(&load, 0x1000, |name| (name == "rbp").then_some(0x2000)), Some(0x1ff8));
        assert_eq!(register_target(&[0xff, 0xd0], 0x1000).as_deref(), Some("rax"));
        assert!(indirect_memory_branch(&[0xff, 0x15, 0x00, 0x00, 0x00, 0x00], 0x1000));
        assert!(!indirect_memory_branch(&[0xe8, 0x00, 0x00, 0x00, 0x00], 0x1000));
    }

    #[test]
    fn rip_relative_lea_and_load_report_the_data_address() {
        let lea = disassemble(&[0x48, 0x8d, 0x05, 0x00, 0x00, 0x00, 0x00], 0x1000, 1, 64);
        assert_eq!(lea[0].mem, Some(0x1007));
        assert_eq!(lea[0].target, None);
        let load = disassemble(&[0x8b, 0x05, 0x10, 0x00, 0x00, 0x00], 0x2000, 1, 64);
        assert_eq!(load[0].mem, Some(0x2016));
        let plain = disassemble(&[0x90], 0x1000, 1, 64);
        assert_eq!(plain[0].mem, None);
    }

    #[test]
    fn constants_include_the_mov_immediate() {
        let values = constants(&[0xbf, 0x20, 0x4e, 0x00, 0x00], 0x1000);
        assert!(values.contains(&0x4e20), "{values:?}");
    }

    #[test]
    fn explain_mov_immediate_and_add() {
        let none = |_: u64, _: usize| None;
        let mov = explain(&[0xbf, 0x20, 0x4e, 0x00, 0x00], 0x1000, |_| None, |_| String::new(), none).unwrap();
        assert!(mov.starts_with("edi becomes 0x4e20"), "{mov}");
        let add = explain(&[0x83, 0xc2, 0x01], 0x1000, |name| (name == "edx").then_some(7), |_| String::new(), none).unwrap();
        assert!(add.contains("edx becomes edx + 0x1"), "{add}");
        assert!(add.contains("= 0x8"), "{add}");
        assert!(add.contains("edx=0x7"), "{add}");
        let call = explain(&[0xe8, 0x00, 0x00, 0x00, 0x00], 0x1000, |_| None, |_| "usleep".into(), none).unwrap();
        assert_eq!(call, "calls usleep");
    }

    #[test]
    fn memory_access_covers_the_operand_and_a_push() {
        // mov dword [rax+4], ecx
        let store = memory_accesses(&[0x89, 0x48, 0x04], 0x1000, |name| (name == "rax").then_some(0x2000));
        assert_eq!(store, vec![(0x2004, 4)]);
        // push rax
        let push = memory_accesses(&[0x50], 0x1000, |name| (name == "rsp").then_some(0x8008));
        assert_eq!(push, vec![(0x8000, 8)]);
        assert!(ranges_overlap(0x2004, 4, 0x2006, 3));
        assert!(!ranges_overlap(0x2000, 4, 0x2004, 4));
    }

    #[test]
    fn explain_reads_a_memory_operand_and_a_conditional_jump() {
        // mov eax, [rip+0]
        let load = explain(
            &[0x8b, 0x05, 0x00, 0x00, 0x00, 0x00],
            0x1000,
            |_| None,
            |_| String::new(),
            |addr, len| (addr == 0x1006 && len == 4).then(|| 0x11223344u32.to_le_bytes().to_vec()),
        )
        .unwrap();
        assert!(load.contains("[0x1006]=0x11223344"), "{load}");
        // jz +0
        let taken = explain(
            &[0x74, 0x00],
            0x1000,
            |name| (name == "zf").then_some(1),
            |_| String::new(),
            |_, _| None,
        )
        .unwrap();
        assert!(taken.contains("jump is taken"), "{taken}");
        let skipped = explain(
            &[0x74, 0x00],
            0x1000,
            |name| matches!(name, "cf" | "zf" | "sf" | "of" | "pf").then_some(0),
            |_| String::new(),
            |_, _| None,
        )
        .unwrap();
        assert!(skipped.contains("jump is not taken"), "{skipped}");
    }

    #[test]
    fn nop_and_ret() {
        let d = disassemble(&[0x90, 0xc3], 0x1000, 4, 64);
        assert_eq!(d.len(), 2);
        assert_eq!(d[0].text.to_ascii_lowercase(), "nop");
        assert_eq!(d[1].flow, Flow::Return);
        assert_eq!(d[0].next, 0x1001);
    }

    #[test]
    fn insn_side_effects_report_written_registers_and_flags() {
        // mov esi,[rbx+6Ch] writes esi and leaves eax alone.
        let (written, flags) = insn_side_effects(&[0x8b, 0x73, 0x6c], 0x1000).expect("mov esi");
        assert_eq!(written, 1 << 6, "{written:#x}");
        assert!(!flags);
        // mov eax,1 writes eax.
        let (written, flags) = insn_side_effects(&[0xb8, 0x01, 0x00, 0x00, 0x00], 0x1000).expect("mov eax");
        assert_eq!(written, 1 << 0, "{written:#x}");
        assert!(!flags);
        // mov rbp,rsp writes rbp and leaves rsp alone.
        let (written, flags) = insn_side_effects(&[0x48, 0x89, 0xe5], 0x1000).expect("mov rbp,rsp");
        assert_eq!(written, 1 << 5, "{written:#x}");
        assert!(!flags);
        // add eax,1 writes eax and flags.
        let (written, flags) = insn_side_effects(&[0x83, 0xc0, 0x01], 0x1000).expect("add eax");
        assert_eq!(written, 1 << 0, "{written:#x}");
        assert!(flags);
        // cmp eax,1 writes flags and leaves eax alone.
        let (written, flags) = insn_side_effects(&[0x83, 0xf8, 0x01], 0x1000).expect("cmp eax");
        assert_eq!(written, 0, "{written:#x}");
        assert!(flags);
    }

    #[test]
    fn disassemble_continues_past_an_invalid_byte() {
        // nop; push es (invalid in 64-bit); nop; ret
        let bytes = [0x90, 0x06, 0x90, 0xc3];
        let rows = disassemble(&bytes, 0x1000, 8, 64);
        assert_eq!(rows.len(), 4, "{rows:?}");
        assert_eq!(rows[0].text.to_ascii_lowercase(), "nop");
        assert!(rows[1].text.starts_with("db "), "{:?}", rows[1]);
        assert_eq!(rows[1].bytes, vec![0x06]);
        assert_eq!(rows[1].addr, 0x1001);
        assert_eq!(rows[2].text.to_ascii_lowercase(), "nop");
        assert_eq!(rows[2].addr, 0x1002);
        assert_eq!(rows[3].flow, Flow::Return);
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

    #[test]
    fn byte_offset_jump_table_lists_each_case() {
        // cmp edi, 2; ja +0x10; lea rdx, [rip+0xf]; movzx eax, [rdx+rdi];
        // add rax, rdx; jmp rax
        let code: &[u8] = &[
            0x83, 0xff, 0x02, 0x77, 0x10, 0x48, 0x8d, 0x15, 0x0f, 0x00, 0x00, 0x00, 0x0f, 0xb6, 0x04, 0x3a,
            0x48, 0x01, 0xd0, 0xff, 0xe0,
        ];
        let table = 0x101bu64;
        let offs = [0u8, 2, 4];
        let found = switches(code, 0x1000, &|addr, buf| {
            let slot = addr.wrapping_sub(table) as usize;
            let Some(off) = offs.get(slot) else { return false };
            buf[0] = *off;
            true
        });
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].at, 0x1013);
        assert_eq!(found[0].cases, vec![table, table + 2, table + 4]);
        assert_eq!(found[0].default_target, Some(0x1015));
    }

    #[test]
    fn sequential_compares_form_a_cascade() {
        // cmp edi,1; je case1; cmp edi,2; je case2; cmp edi,3; je case3; mov eax,99; ret
        let code: &[u8] = &[
            0x83, 0xff, 0x01, 0x74, 0x0e, 0x83, 0xff, 0x02, 0x74, 0x0f, 0x83, 0xff, 0x03, 0x74, 0x10, 0xb8,
            0x63, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x0b, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x16, 0x00, 0x00, 0x00,
            0xc3, 0xb8, 0x21, 0x00, 0x00, 0x00, 0xc3,
        ];
        let found = cascades(code, 0x1000);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].at, 0x1000);
        assert_eq!(
            found[0].cases,
            vec![
                CascadeCase { value: 1, target: 0x1013 },
                CascadeCase { value: 2, target: 0x1019 },
                CascadeCase { value: 3, target: 0x101f },
            ]
        );
        assert_eq!(found[0].default_target, Some(0x100f));
    }

    #[test]
    fn gcc_else_if_chain_follows_the_not_equal_jumps() {
        let code = hex_bytes(
            "f30f1efa554889e5897dfc837dfc017507b80b000000eb1f837dfc027507b816000000eb12837dfc037507b821000000eb05b8630000005dc3",
        );
        let found = cascades(&code, 0x1000);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].at, 0x100b);
        assert_eq!(
            found[0].cases.iter().map(|case| (case.value, case.target)).collect::<Vec<_>>(),
            vec![(1, 0x1011), (2, 0x101e), (3, 0x102b)]
        );
        assert_eq!(found[0].default_target, Some(0x1032));
    }

    #[test]
    fn gcc_switch_tree_keeps_equality_cases_and_the_default() {
        let code = hex_bytes(
            "f30f1efa554889e5897dfc837dfc037422837dfc037f23837dfc017408837dfc027409eb15b80b000000eb13b816000000eb0cb821000000eb05b8630000005dc3",
        );
        let found = cascades(&code, 0x1000);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].at, 0x100b);
        let targets: Vec<u64> = found[0].cases.iter().map(|case| case.target).collect();
        assert_eq!(targets, vec![0x1033, 0x1025, 0x102c], "{found:?}");
        assert_eq!(found[0].default_target, Some(0x103a));
    }

    #[test]
    fn subtract_and_decrement_chain_lists_each_case() {
        let code: &[u8] = &[
            0x83, 0xef, 0x01, 0x74, 0x0c, 0xff, 0xcf, 0x74, 0x0e, 0xff, 0xcf, 0x74, 0x10, 0xeb, 0x14, 0x90,
            0x90, 0xb8, 0x0b, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x16, 0x00, 0x00, 0x00, 0xc3, 0xb8, 0x21, 0x00,
            0x00, 0x00, 0xc3, 0xb8, 0x63, 0x00, 0x00, 0x00, 0xc3,
        ];
        let found = cascades(code, 0x1000);
        assert_eq!(found.len(), 1, "{found:?}");
        assert_eq!(found[0].at, 0x1000);
        assert_eq!(
            found[0].cases.iter().map(|case| (case.value, case.target)).collect::<Vec<_>>(),
            vec![(1, 0x1011), (2, 0x1017), (3, 0x101d)]
        );
        assert_eq!(found[0].default_target, Some(0x1023));
    }

    #[test]
    fn one_compare_or_a_jump_table_bound_is_not_a_cascade() {
        let one: &[u8] = &[0x83, 0xff, 0x01, 0x75, 0x01, 0xc3, 0xc3];
        assert!(cascades(one, 0x1000).is_empty());
        // cmp edi, 2; ja +0x18; then the usual relative jump-table setup
        let table: &[u8] = &[
            0x83, 0xff, 0x02, 0x77, 0x18, 0x89, 0xff, 0x48, 0x8d, 0x15, 0xf2, 0x0f, 0x00, 0x00, 0x48, 0x63,
            0x04, 0xba, 0x48, 0x01, 0xd0, 0xff, 0xe0,
        ];
        assert!(cascades(table, 0x1000).is_empty(), "{:?}", cascades(table, 0x1000));
    }

    fn hex_bytes(text: &str) -> Vec<u8> {
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn repeated_string_is_only_a_prefixed_string_instruction() {
        // rep movsb, repe cmpsb, repne scasb. movsb alone, rep ret, and pause are not.
        assert!(repeated_string(&[0xf3, 0xa4], 0x1000, 64));
        assert!(repeated_string(&[0xf3, 0xa6], 0x1000, 64));
        assert!(repeated_string(&[0xf2, 0xae], 0x1000, 64));
        assert!(!repeated_string(&[0xa4], 0x1000, 64));
        assert!(!repeated_string(&[0xf3, 0xc3], 0x1000, 64));
        assert!(!repeated_string(&[0xf3, 0x90], 0x1000, 64));
        assert!(!repeated_string(&[0x90], 0x1000, 64));
    }
}
