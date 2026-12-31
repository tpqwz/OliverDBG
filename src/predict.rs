//! Static general-register prediction inside one procedure.
//!
//! The walk starts at each procedure entry with an unknown register file and a
//! known `rsp` offset of zero. A later instruction keeps a value only when
//! every incoming path agrees. FPU and XMM registers are left alone.

use iced_x86::{Decoder, DecoderOptions, FlowControl, Instruction, Mnemonic, OpKind, Register};
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};

const MAX_PROC_INSNS: usize = 4096;
const MAX_VISITS: usize = 24;
const GPR_COUNT: usize = 16;

/// One predicted value. `Stack` is an offset from `rsp` at procedure entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Value {
    Const(u64),
    Stack(i64),
}

/// Prediction at one instruction, taken from the registers the instruction reads
/// and from a known value the instruction writes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Site {
    pub addr: u64,
    /// Listing text, already marked with `=>`. Empty when nothing is known.
    pub note: String,
    /// SysV integer arguments. A constant, a known address, or a stack slot.
    /// `None` when that register is unknown.
    pub args: [Option<Value>; 6],
    /// Tracked `rsp` offset from procedure entry, when that offset is known.
    pub rsp: Option<i64>,
    /// Tracked `rbp` offset from procedure entry, when that offset is known.
    pub rbp: Option<i64>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Slot {
    Unknown,
    Known(Value),
}

impl Slot {
    fn value(self) -> Option<Value> {
        match self {
            Slot::Known(value) => Some(value),
            Slot::Unknown => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct State {
    gpr: [Slot; GPR_COUNT],
}

impl State {
    fn entry() -> Self {
        let mut state = Self {
            gpr: [Slot::Unknown; GPR_COUNT],
        };
        state.gpr[4] = Slot::Known(Value::Stack(0));
        state
    }

    fn merge(self, other: Self) -> Self {
        let mut out = self;
        for index in 0..GPR_COUNT {
            if out.gpr[index] != other.gpr[index] {
                out.gpr[index] = Slot::Unknown;
            }
        }
        out
    }
}

/// Walk each procedure in `bytes`. `starts` are extra procedure entries.
pub fn predict(bytes: &[u8], base: u64, starts: &[u64]) -> HashMap<u64, Site> {
    let map = decode_map(bytes, base);
    if map.is_empty() {
        return HashMap::new();
    }
    let end = base.saturating_add(bytes.len() as u64);
    let procs = procedure_starts(&map, base, end, starts);
    let mut out = HashMap::new();
    for (index, start) in procs.iter().copied().enumerate() {
        let limit = procs.get(index + 1).copied().unwrap_or(end);
        for site in predict_proc(&map, start, limit) {
            out.insert(site.addr, site);
        }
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

fn predict_proc(map: &BTreeMap<u64, Instruction>, start: u64, limit: u64) -> Vec<Site> {
    let reach = reachable(map, start, limit);
    if reach.is_empty() {
        return Vec::new();
    }
    let mut incoming: HashMap<u64, State> = HashMap::new();
    incoming.insert(start, State::entry());
    let mut work = VecDeque::from([start]);
    let mut visits: HashMap<u64, usize> = HashMap::new();
    while let Some(addr) = work.pop_front() {
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        let seen = visits.entry(addr).or_insert(0);
        if *seen >= MAX_VISITS {
            continue;
        }
        *seen += 1;
        let Some(state) = incoming.get(&addr).copied() else {
            continue;
        };
        let next_state = apply(state, insn);
        for succ in successors(insn) {
            if !reach.contains(&succ) {
                continue;
            }
            let merged = match incoming.get(&succ) {
                Some(have) => have.merge(next_state),
                None => next_state,
            };
            if incoming.get(&succ) != Some(&merged) {
                incoming.insert(succ, merged);
                work.push_back(succ);
            }
        }
    }
    let mut sites = Vec::new();
    for addr in reach {
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        let Some(state) = incoming.get(&addr).copied() else {
            continue;
        };
        sites.push(site_of(state, insn));
    }
    sites
}

fn reachable(map: &BTreeMap<u64, Instruction>, start: u64, limit: u64) -> BTreeSet<u64> {
    let mut seen = BTreeSet::new();
    let mut work = VecDeque::from([start]);
    while let Some(addr) = work.pop_front() {
        if seen.len() >= MAX_PROC_INSNS {
            break;
        }
        if addr < start || addr >= limit || !map.contains_key(&addr) || !seen.insert(addr) {
            continue;
        }
        let insn = map[&addr];
        if matches!(
            insn.flow_control(),
            FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt
        ) {
            continue;
        }
        if insn.flow_control() == FlowControl::IndirectBranch {
            continue;
        }
        for succ in successors(&insn) {
            if succ >= start && succ < limit {
                work.push_back(succ);
            }
        }
    }
    seen
}

fn successors(insn: &Instruction) -> Vec<u64> {
    match insn.flow_control() {
        FlowControl::UnconditionalBranch => near_target(insn).into_iter().collect(),
        FlowControl::ConditionalBranch => {
            let mut out = vec![insn.next_ip()];
            if let Some(target) = near_target(insn) {
                if target != insn.next_ip() {
                    out.push(target);
                }
            }
            out
        }
        FlowControl::IndirectBranch | FlowControl::Return | FlowControl::Exception | FlowControl::Interrupt => {
            Vec::new()
        }
        _ => vec![insn.next_ip()],
    }
}

fn near_target(insn: &Instruction) -> Option<u64> {
    let target = insn.near_branch_target();
    (target != 0).then_some(target)
}

fn site_of(state: State, insn: &Instruction) -> Site {
    let after = apply(state, insn);
    let mut parts = Vec::new();
    for (index, name) in read_names(insn) {
        if let Some(value) = state.gpr[index].value() {
            parts.push(format!("{name}={}", show(value, name)));
        }
    }
    for (index, name) in write_names(insn) {
        if let Some(value) = after.gpr[index].value() {
            let text = format!("{name}={}", show(value, name));
            if !parts.iter().any(|have| have == &text) {
                parts.push(text);
            }
        }
    }
    if let Some(stack) = stack_access(state, insn) {
        parts.push(stack);
    }
    let note = if parts.is_empty() {
        String::new()
    } else {
        format!("=> {}", parts.join(" "))
    };
    let mut args = [None; 6];
    if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
        const ARG: [usize; 6] = [7, 6, 2, 1, 8, 9];
        for (slot, index) in ARG.iter().copied().enumerate() {
            if let Slot::Known(value) = state.gpr[index] {
                args[slot] = Some(value);
            }
        }
    }
    Site {
        addr: insn.ip(),
        note,
        args,
        rsp: match state.gpr[4] {
            Slot::Known(Value::Stack(off)) => Some(off),
            _ => None,
        },
        rbp: match state.gpr[5] {
            Slot::Known(Value::Stack(off)) => Some(off),
            _ => None,
        },
    }
}

/// 8-byte slot that contains `at`, measured from `rsp` at procedure entry.
fn slot_base(at: i64) -> i64 {
    at.div_euclid(8) * 8
}

fn raw_stack(off: i64) -> String {
    if off == 0 {
        "rsp".into()
    } else if off > 0 {
        format!("rsp+{off:#x}")
    } else {
        format!("rsp-{:#x}", -off)
    }
}

/// `RETADDR`, `LOCAL.n`, or `ARG.n` for an offset from procedure-entry `rsp`.
/// The return address sits at entry `rsp`. `LOCAL.0` is the slot below that,
/// which is the saved `rbp` in a standard frame. Local data continues downward.
/// `ARG.1` is the first stack argument, above the return address. A SysV
/// register argument is not `ARG.n`. The index is decimal.
pub fn stack_name(at: i64) -> Option<String> {
    let base = slot_base(at);
    if base == 0 {
        Some("RETADDR".into())
    } else if base > 0 {
        Some(format!("ARG.{}", base / 8))
    } else {
        let n = ((-base) / 8) - 1;
        Some(format!("LOCAL.{n}"))
    }
}

/// Byte offset from procedure-entry `rsp` for `RETADDR`, `LOCAL.n`, or `ARG.n`.
pub fn stack_slot(name: &str) -> Option<i64> {
    if name.eq_ignore_ascii_case("RETADDR") {
        return Some(0);
    }
    let (kind, index) = name.split_once('.')?;
    if index.is_empty() || !index.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let n: u32 = index.parse().ok()?;
    if kind.eq_ignore_ascii_case("ARG") {
        if n == 0 {
            return None;
        }
        Some(i64::from(n) * 8)
    } else if kind.eq_ignore_ascii_case("LOCAL") {
        Some(-8 * (i64::from(n) + 1))
    } else {
        None
    }
}

/// Raw `rsp` offset, with the stack-variable name beside it.
pub fn show_stack(off: i64) -> String {
    let raw = raw_stack(off);
    match stack_name(off) {
        Some(name) => format!("{raw} {name}"),
        None => raw,
    }
}

/// Listing text for a predicted argument or register value.
/// A stack slot keeps the raw `rsp` offset and adds the variable name.
pub fn show_value(value: Value) -> String {
    match value {
        Value::Stack(off) => show_stack(off),
        other => show(other, "rax"),
    }
}

/// GPR index 0..15 when this instruction writes that register.
pub fn written_gpr(bytes: &[u8], ip: u64) -> Option<usize> {
    let mut decoder = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE);
    let mut insn = Instruction::default();
    decoder.decode_out(&mut insn);
    if insn.is_invalid() || insn.len() == 0 {
        return None;
    }
    write_names(&insn).into_iter().next().map(|(index, _)| index)
}

/// SysV argument slot 0..5 for a GPR index, if that register is an argument.
pub fn sysv_slot(gpr: usize) -> Option<usize> {
    const ARG: [usize; 6] = [7, 6, 2, 1, 8, 9];
    ARG.iter().position(|&index| index == gpr)
}

fn show(value: Value, name: &str) -> String {
    match value {
        Value::Const(n) => {
            let masked = match width_of(name) {
                8 => n & 0xff,
                16 => n & 0xffff,
                32 => n & 0xffff_ffff,
                _ => n,
            };
            format!("{masked:#x}")
        }
        Value::Stack(off) => {
            if off == 0 {
                "rsp".into()
            } else if off > 0 {
                format!("rsp+{off:#x}")
            } else {
                format!("rsp-{:#x}", -off)
            }
        }
    }
}

fn width_of(name: &str) -> u32 {
    match name {
        "al" | "bl" | "cl" | "dl" | "sil" | "dil" | "bpl" | "spl" | "r8b" | "r9b" | "r10b" | "r11b"
        | "r12b" | "r13b" | "r14b" | "r15b" | "ah" | "bh" | "ch" | "dh" => 8,
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" | "r8w" | "r9w" | "r10w" | "r11w" | "r12w"
        | "r13w" | "r14w" | "r15w" => 16,
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" | "r8d" | "r9d" | "r10d" | "r11d"
        | "r12d" | "r13d" | "r14d" | "r15d" => 32,
        _ => 64,
    }
}

fn read_names(insn: &Instruction) -> Vec<(usize, &'static str)> {
    let mut out = Vec::new();
    let mut seen = [false; GPR_COUNT];
    let mut push = |reg: Register, out: &mut Vec<(usize, &'static str)>| {
        if let Some(index) = gpr_index(reg) {
            if !seen[index] {
                seen[index] = true;
                out.push((index, reg_name(reg)));
            }
        }
    };
    for op in 0..insn.op_count() {
        match insn.op_kind(op) {
            OpKind::Register if op != 0 || reads_dest(insn) => push(insn.op_register(op), &mut out),
            OpKind::Memory => {
                push(insn.memory_base(), &mut out);
                push(insn.memory_index(), &mut out);
            }
            _ => {}
        }
    }
    if insn.is_stack_instruction() {
        push(Register::RSP, &mut out);
    }
    if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
        for reg in [
            Register::RDI,
            Register::RSI,
            Register::RDX,
            Register::RCX,
            Register::R8,
            Register::R9,
        ] {
            push(reg, &mut out);
        }
    }
    out
}

fn write_names(insn: &Instruction) -> Vec<(usize, &'static str)> {
    let mut out = Vec::new();
    if insn.op_count() > 0 && insn.op_kind(0) == OpKind::Register && writes_dest(insn) {
        let reg = insn.op_register(0);
        if let Some(index) = gpr_index(reg) {
            out.push((index, reg_name(reg)));
        }
    }
    if matches!(insn.mnemonic(), Mnemonic::Push | Mnemonic::Pop | Mnemonic::Call) || insn.mnemonic() == Mnemonic::Ret {
        if !out.iter().any(|(index, _)| *index == 4) {
            out.push((4, "rsp"));
        }
    }
    out
}

fn reads_dest(insn: &Instruction) -> bool {
    !matches!(
        insn.mnemonic(),
        Mnemonic::Mov
            | Mnemonic::Movzx
            | Mnemonic::Movsx
            | Mnemonic::Movsxd
            | Mnemonic::Lea
            | Mnemonic::Pop
    ) || (insn.mnemonic() == Mnemonic::Xor
        && insn.op_kind(0) == OpKind::Register
        && insn.op_kind(1) == OpKind::Register
        && insn.op_register(0).full_register() == insn.op_register(1).full_register())
}

fn writes_dest(insn: &Instruction) -> bool {
    !matches!(
        insn.mnemonic(),
        Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Push | Mnemonic::Jmp | Mnemonic::Call
    ) && !matches!(insn.flow_control(), FlowControl::ConditionalBranch)
}

fn stack_access(state: State, insn: &Instruction) -> Option<String> {
    for op in 0..insn.op_count() {
        if insn.op_kind(op) != OpKind::Memory || insn.is_ip_rel_memory_operand() {
            continue;
        }
        if insn.memory_index() != Register::None {
            continue;
        }
        let base = insn.memory_base();
        let Some(index) = gpr_index(base) else {
            continue;
        };
        let Slot::Known(Value::Stack(off)) = state.gpr[index] else {
            continue;
        };
        let disp = insn.memory_displacement64() as i64;
        let at = off.wrapping_add(disp);
        let text = format!("stack {}", show_stack(at));
        return Some(text);
    }
    None
}

fn apply(mut state: State, insn: &Instruction) -> State {
    if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
        clobber_caller_saved(&mut state);
        return state;
    }
    match insn.mnemonic() {
        Mnemonic::Mov => apply_mov(&mut state, insn),
        Mnemonic::Lea => apply_lea(&mut state, insn),
        Mnemonic::Xor => apply_xor(&mut state, insn),
        Mnemonic::Add => apply_add(&mut state, insn, false),
        Mnemonic::Sub => apply_add(&mut state, insn, true),
        Mnemonic::Inc => apply_delta(&mut state, insn, 1),
        Mnemonic::Dec => apply_delta(&mut state, insn, -1),
        Mnemonic::Push => apply_push(&mut state),
        Mnemonic::Pop => apply_pop(&mut state, insn),
        Mnemonic::Leave => apply_leave(&mut state),
        Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Pause => {}
        Mnemonic::Cmp | Mnemonic::Test => {}
        Mnemonic::Jmp | Mnemonic::Ret => {}
        _ if matches!(insn.flow_control(), FlowControl::ConditionalBranch) => {}
        Mnemonic::Syscall => clobber_syscall(&mut state),
        _ => clobber_unknown(&mut state, insn),
    }
    state
}

fn apply_mov(state: &mut State, insn: &Instruction) {
    if insn.op_kind(0) != OpKind::Register {
        return;
    }
    let dest = insn.op_register(0);
    let Some(index) = gpr_index(dest) else {
        return;
    };
    let bits = dest.size() as u32 * 8;
    let value = match insn.op_kind(1) {
        kind if is_immediate(kind) => Some(Slot::Known(Value::Const(zero_extend(insn.immediate(1), bits)))),
        OpKind::Register => copy_reg(state, insn.op_register(1), bits),
        _ => None,
    };
    state.gpr[index] = value.unwrap_or(Slot::Unknown);
    if bits == 32 {
        if let Slot::Known(Value::Const(n)) = state.gpr[index] {
            state.gpr[index] = Slot::Known(Value::Const(n & 0xffff_ffff));
        } else if matches!(state.gpr[index], Slot::Known(Value::Stack(_))) {
            state.gpr[index] = Slot::Unknown;
        }
    }
}

fn apply_lea(state: &mut State, insn: &Instruction) {
    if insn.op_kind(0) != OpKind::Register {
        return;
    }
    let Some(index) = gpr_index(insn.op_register(0)) else {
        return;
    };
    state.gpr[index] = lea_value(state, insn).map(Slot::Known).unwrap_or(Slot::Unknown);
    if insn.op_register(0).size() == 4 {
        if let Slot::Known(Value::Const(n)) = state.gpr[index] {
            state.gpr[index] = Slot::Known(Value::Const(n & 0xffff_ffff));
        } else {
            state.gpr[index] = Slot::Unknown;
        }
    }
}

fn lea_value(state: &State, insn: &Instruction) -> Option<Value> {
    if insn.is_ip_rel_memory_operand() {
        return Some(Value::Const(insn.ip_rel_memory_address()));
    }
    let disp = insn.memory_displacement64() as i64;
    let base = match gpr_index(insn.memory_base()) {
        Some(index) => state.gpr[index].value()?,
        None if insn.memory_base() == Register::None => Value::Const(0),
        None => return None,
    };
    let mut addr = match base {
        Value::Const(n) => Value::Const(n.wrapping_add(disp as u64)),
        Value::Stack(off) => Value::Stack(off.wrapping_add(disp)),
    };
    if insn.memory_index() != Register::None {
        let index = gpr_index(insn.memory_index())?;
        let Value::Const(n) = state.gpr[index].value()? else {
            return None;
        };
        let scaled = n.wrapping_mul(insn.memory_index_scale() as u64);
        addr = match addr {
            Value::Const(base) => Value::Const(base.wrapping_add(scaled)),
            Value::Stack(off) => Value::Stack(off.wrapping_add(scaled as i64)),
        };
    }
    Some(addr)
}

fn apply_xor(state: &mut State, insn: &Instruction) {
    if insn.op_kind(0) == OpKind::Register
        && insn.op_kind(1) == OpKind::Register
        && insn.op_register(0).full_register() == insn.op_register(1).full_register()
    {
        if let Some(index) = gpr_index(insn.op_register(0)) {
            state.gpr[index] = Slot::Known(Value::Const(0));
            return;
        }
    }
    clobber_unknown(state, insn);
}

fn apply_add(state: &mut State, insn: &Instruction, sub: bool) {
    if insn.op_kind(0) != OpKind::Register || !is_immediate(insn.op_kind(1)) {
        clobber_unknown(state, insn);
        return;
    }
    let dest = insn.op_register(0);
    let Some(index) = gpr_index(dest) else {
        return;
    };
    let bits = dest.size() as u32 * 8;
    let imm = signed_imm(insn, 1);
    let delta = if sub { imm.wrapping_neg() } else { imm };
    state.gpr[index] = match state.gpr[index] {
        Slot::Known(Value::Const(n)) => {
            let next = if bits == 32 {
                ((n as u32 as i64).wrapping_add(delta) as u32) as u64
            } else if bits >= 64 {
                n.wrapping_add(delta as u64)
            } else {
                return clobber_unknown(state, insn);
            };
            Slot::Known(Value::Const(zero_extend(next, bits.max(32))))
        }
        Slot::Known(Value::Stack(off)) if bits >= 64 => Slot::Known(Value::Stack(off.wrapping_add(delta))),
        _ => Slot::Unknown,
    };
}

fn apply_delta(state: &mut State, insn: &Instruction, delta: i64) {
    if insn.op_kind(0) != OpKind::Register {
        clobber_unknown(state, insn);
        return;
    }
    let dest = insn.op_register(0);
    let Some(index) = gpr_index(dest) else {
        return;
    };
    let bits = dest.size() as u32 * 8;
    state.gpr[index] = match state.gpr[index] {
        Slot::Known(Value::Const(n)) if bits >= 32 => {
            let next = if bits == 32 {
                ((n as u32 as i64).wrapping_add(delta) as u32) as u64
            } else {
                n.wrapping_add(delta as u64)
            };
            Slot::Known(Value::Const(next))
        }
        Slot::Known(Value::Stack(off)) if bits >= 64 => Slot::Known(Value::Stack(off.wrapping_add(delta))),
        _ => Slot::Unknown,
    };
}

fn apply_push(state: &mut State) {
    state.gpr[4] = match state.gpr[4] {
        Slot::Known(Value::Stack(off)) => Slot::Known(Value::Stack(off.wrapping_sub(8))),
        _ => Slot::Unknown,
    };
}

fn apply_pop(state: &mut State, insn: &Instruction) {
    if insn.op_kind(0) == OpKind::Register {
        if let Some(index) = gpr_index(insn.op_register(0)) {
            state.gpr[index] = Slot::Unknown;
        }
    }
    state.gpr[4] = match state.gpr[4] {
        Slot::Known(Value::Stack(off)) => Slot::Known(Value::Stack(off.wrapping_add(8))),
        _ => Slot::Unknown,
    };
}

fn apply_leave(state: &mut State) {
    state.gpr[4] = state.gpr[5];
    state.gpr[5] = Slot::Unknown;
    if let Slot::Known(Value::Stack(off)) = state.gpr[4] {
        state.gpr[4] = Slot::Known(Value::Stack(off.wrapping_add(8)));
    }
}

fn copy_reg(state: &State, src: Register, dest_bits: u32) -> Option<Slot> {
    let index = gpr_index(src)?;
    let src_bits = src.size() as u32 * 8;
    match state.gpr[index] {
        Slot::Known(Value::Const(n)) => {
            let masked = if src_bits >= 64 { n } else { n & ((1u64 << src_bits) - 1) };
            Some(Slot::Known(Value::Const(zero_extend(masked, dest_bits.max(src_bits)))))
        }
        Slot::Known(Value::Stack(off)) if src_bits >= 64 && dest_bits >= 64 => Some(Slot::Known(Value::Stack(off))),
        _ => None,
    }
}

fn clobber_caller_saved(state: &mut State) {
    for index in [0usize, 1, 2, 6, 7, 8, 9, 10, 11] {
        state.gpr[index] = Slot::Unknown;
    }
}

fn clobber_syscall(state: &mut State) {
    clobber_caller_saved(state);
}

fn clobber_unknown(state: &mut State, insn: &Instruction) {
    if insn.op_count() > 0 && insn.op_kind(0) == OpKind::Register && writes_dest(insn) {
        if let Some(index) = gpr_index(insn.op_register(0)) {
            state.gpr[index] = Slot::Unknown;
        }
    }
    if matches!(insn.mnemonic(), Mnemonic::Cdq | Mnemonic::Cqo | Mnemonic::Cwd) {
        state.gpr[2] = Slot::Unknown;
    }
    if matches!(insn.mnemonic(), Mnemonic::Mul | Mnemonic::Imul | Mnemonic::Div | Mnemonic::Idiv) {
        state.gpr[0] = Slot::Unknown;
        state.gpr[2] = Slot::Unknown;
    }
    if insn.mnemonic() == Mnemonic::Cpuid {
        for index in [0usize, 1, 2, 3] {
            state.gpr[index] = Slot::Unknown;
        }
    }
}

fn gpr_index(reg: Register) -> Option<usize> {
    Some(match reg.full_register() {
        Register::RAX => 0,
        Register::RCX => 1,
        Register::RDX => 2,
        Register::RBX => 3,
        Register::RSP => 4,
        Register::RBP => 5,
        Register::RSI => 6,
        Register::RDI => 7,
        Register::R8 => 8,
        Register::R9 => 9,
        Register::R10 => 10,
        Register::R11 => 11,
        Register::R12 => 12,
        Register::R13 => 13,
        Register::R14 => 14,
        Register::R15 => 15,
        _ => return None,
    })
}

fn reg_name(reg: Register) -> &'static str {
    match reg {
        Register::RAX => "rax",
        Register::EAX => "eax",
        Register::AX => "ax",
        Register::AL => "al",
        Register::AH => "ah",
        Register::RCX => "rcx",
        Register::ECX => "ecx",
        Register::CX => "cx",
        Register::CL => "cl",
        Register::CH => "ch",
        Register::RDX => "rdx",
        Register::EDX => "edx",
        Register::DX => "dx",
        Register::DL => "dl",
        Register::DH => "dh",
        Register::RBX => "rbx",
        Register::EBX => "ebx",
        Register::BX => "bx",
        Register::BL => "bl",
        Register::BH => "bh",
        Register::RSP => "rsp",
        Register::ESP => "esp",
        Register::SP => "sp",
        Register::SPL => "spl",
        Register::RBP => "rbp",
        Register::EBP => "ebp",
        Register::BP => "bp",
        Register::BPL => "bpl",
        Register::RSI => "rsi",
        Register::ESI => "esi",
        Register::SI => "si",
        Register::SIL => "sil",
        Register::RDI => "rdi",
        Register::EDI => "edi",
        Register::DI => "di",
        Register::DIL => "dil",
        Register::R8 => "r8",
        Register::R8D => "r8d",
        Register::R8W => "r8w",
        Register::R8L => "r8b",
        Register::R9 => "r9",
        Register::R9D => "r9d",
        Register::R9W => "r9w",
        Register::R9L => "r9b",
        Register::R10 => "r10",
        Register::R10D => "r10d",
        Register::R10W => "r10w",
        Register::R10L => "r10b",
        Register::R11 => "r11",
        Register::R11D => "r11d",
        Register::R11W => "r11w",
        Register::R11L => "r11b",
        Register::R12 => "r12",
        Register::R12D => "r12d",
        Register::R12W => "r12w",
        Register::R12L => "r12b",
        Register::R13 => "r13",
        Register::R13D => "r13d",
        Register::R13W => "r13w",
        Register::R13L => "r13b",
        Register::R14 => "r14",
        Register::R14D => "r14d",
        Register::R14W => "r14w",
        Register::R14L => "r14b",
        Register::R15 => "r15",
        Register::R15D => "r15d",
        Register::R15W => "r15w",
        Register::R15L => "r15b",
        _ => "reg",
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

fn signed_imm(insn: &Instruction, operand: u32) -> i64 {
    let raw = insn.immediate(operand);
    match insn.op_kind(operand) {
        OpKind::Immediate8 | OpKind::Immediate8to16 | OpKind::Immediate8to32 | OpKind::Immediate8to64 => raw as i8 as i64,
        OpKind::Immediate16 => raw as i16 as i64,
        OpKind::Immediate32 | OpKind::Immediate32to64 => raw as i32 as i64,
        _ => raw as i64,
    }
}

fn zero_extend(value: u64, bits: u32) -> u64 {
    if bits >= 64 {
        value
    } else {
        value & ((1u64 << bits) - 1)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn predicted_immediate_is_on_the_load() {
        // mov edi, 0x4e20; ret
        let found = predict(&[0xbf, 0x20, 0x4e, 0x00, 0x00, 0xc3], 0x1000, &[]);
        let site = found.get(&0x1000).expect("mov");
        assert!(site.note.contains("edi=0x4e20"), "{}", site.note);
    }

    #[test]
    fn xor_zero_lea_and_copy_are_known() {
        // xor esi, esi; lea rdi, [rip+0]; mov rdx, rdi; ret
        let code = [0x31, 0xf6, 0x48, 0x8d, 0x3d, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0xfa, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        assert!(found[&0x1000].note.contains("esi=0x0"), "{}", found[&0x1000].note);
        assert!(found[&0x1002].note.contains("rdi=0x1009"), "{}", found[&0x1002].note);
        assert!(found[&0x1009].note.contains("rdx=0x1009"), "{}", found[&0x1009].note);
    }

    #[test]
    fn add_and_sub_of_a_constant_update_the_register() {
        // mov eax, 1; add eax, 2; sub eax, 1; ret
        let code = [0xb8, 0x01, 0x00, 0x00, 0x00, 0x83, 0xc0, 0x02, 0x83, 0xe8, 0x01, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        assert!(found[&0x1005].note.contains("eax=0x3"), "{}", found[&0x1005].note);
        assert!(found[&0x1008].note.contains("eax=0x2"), "{}", found[&0x1008].note);
    }

    #[test]
    fn join_with_two_values_leaves_the_register_blank() {
        // cmp edi, 0; je else; mov eax, 11; jmp end; else: mov eax, 22; end: mov ecx, eax; ret
        let code = [
            0x83, 0xff, 0x00, 0x74, 0x07, 0xb8, 0x0b, 0x00, 0x00, 0x00, 0xeb, 0x05, 0xb8, 0x16, 0x00, 0x00,
            0x00, 0x89, 0xc1, 0xc3,
        ];
        let found = predict(&code, 0x1000, &[]);
        let join = found.get(&0x1011).expect("join");
        assert!(!join.note.contains("eax="), "{}", join.note);
        assert!(!join.note.contains("ecx="), "{}", join.note);
    }

    #[test]
    fn a_load_clears_the_register() {
        // mov eax, 1; mov eax, [rbp-4]; mov ecx, eax; ret
        let code = [0xb8, 0x01, 0x00, 0x00, 0x00, 0x8b, 0x45, 0xfc, 0x89, 0xc1, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        let use_eax = found.get(&0x1008).expect("copy");
        assert!(!use_eax.note.contains("eax="), "{}", use_eax.note);
    }

    #[test]
    fn call_records_constant_arguments() {
        // mov edi, 0x1234; call helper; ret; helper: ret
        let code = [0xbf, 0x34, 0x12, 0x00, 0x00, 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        let call = found.get(&0x1005).expect("call");
        assert_eq!(call.args[0], Some(Value::Const(0x1234)));
        assert!(call.note.contains("rdi=0x1234") || call.note.contains("edi=0x1234"), "{}", call.note);
    }

    #[test]
    fn call_records_a_stack_slot_argument() {
        // lea rdi, [rsp-0x10]; call helper; ret; helper: ret
        let code = [0x48, 0x8d, 0x7c, 0x24, 0xf0, 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        let call = found.get(&0x1005).expect("call");
        assert_eq!(call.args[0], Some(Value::Stack(-0x10)));
        assert!(call.note.contains("rdi=rsp-0x10"), "{}", call.note);
    }

    #[test]
    fn call_records_a_known_address_argument() {
        // lea rdi, [rip+0]; call helper; ret; helper: ret
        let code = [0x48, 0x8d, 0x3d, 0x00, 0x00, 0x00, 0x00, 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        let call = found.get(&0x1007).expect("call");
        assert_eq!(call.args[0], Some(Value::Const(0x1007)));
    }

    #[test]
    fn unknown_call_clears_caller_saved_and_keeps_rbx() {
        // mov ebx, 7; mov edi, 1; call helper; mov eax, ebx; ret; helper: ret
        let code = [
            0xbb, 0x07, 0x00, 0x00, 0x00, 0xbf, 0x01, 0x00, 0x00, 0x00, 0xe8, 0x02, 0x00, 0x00, 0x00, 0x89,
            0xd8, 0xc3, 0xc3,
        ];
        let found = predict(&code, 0x1000, &[]);
        let after = found.get(&0x100f).expect("after call");
        assert!(after.note.contains("ebx=0x7") || after.note.contains("rbx=0x7"), "{}", after.note);
        assert!(!after.note.contains("edi="), "{}", after.note);
    }

    #[test]
    fn frame_setup_names_a_stack_slot() {
        // push rbp; mov rbp, rsp; sub rsp, 0x20; lea rax, [rbp-0x10]; ret
        let code = [0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x48, 0x8d, 0x45, 0xf0, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        let lea = found.get(&0x1008).expect("lea");
        assert!(lea.note.contains("rax=rsp-0x18") || lea.note.contains("stack rsp-0x18"), "{}", lea.note);
        assert!(lea.note.contains("LOCAL.2"), "{}", lea.note);
    }

    #[test]
    fn stack_names_use_eight_byte_slots() {
        assert_eq!(stack_slot("RETADDR"), Some(0));
        assert_eq!(stack_slot("LOCAL.0"), Some(-8));
        assert_eq!(stack_slot("LOCAL.1"), Some(-16));
        assert_eq!(stack_slot("ARG.1"), Some(8));
        assert_eq!(stack_slot("ARG.0"), None);
        assert_eq!(stack_name(0).as_deref(), Some("RETADDR"));
        assert_eq!(stack_name(-8).as_deref(), Some("LOCAL.0"));
        assert_eq!(stack_name(-16).as_deref(), Some("LOCAL.1"));
        assert_eq!(stack_name(-0x28).as_deref(), Some("LOCAL.4"));
        assert_eq!(stack_name(8).as_deref(), Some("ARG.1"));
        assert_eq!(stack_name(-0x1c).as_deref(), Some("LOCAL.3"));
        assert_eq!(show_stack(-0x28), "rsp-0x28 LOCAL.4");
    }

    #[test]
    fn frame_pointer_names_a_local_and_the_return_slot() {
        // push rbp; mov rbp, rsp; sub rsp, 0x20; mov [rbp-8], rax; lea rax, [rbp-0x20]; mov rax, [rbp+8]; ret
        let code = [
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x20, 0x48, 0x89, 0x45, 0xf8, 0x48, 0x8d, 0x45, 0xe0,
            0x48, 0x8b, 0x45, 0x08, 0xc3,
        ];
        let found = predict(&code, 0x1000, &[]);
        let store = found.get(&0x1008).expect("canary store");
        assert!(store.note.contains("LOCAL.1"), "{}", store.note);
        assert!(store.note.contains("stack rsp-0x10"), "{}", store.note);
        let lea = found.get(&0x100c).expect("lea");
        assert!(lea.note.contains("LOCAL.4"), "{}", lea.note);
        let ret = found.get(&0x1010).expect("retaddr load");
        assert!(ret.note.contains("RETADDR"), "{}", ret.note);
        assert_eq!(found[&0x1000].rsp, Some(0));
    }

    #[test]
    fn spilled_register_home_is_local_and_stack_arg_is_arg() {
        // push rbp; mov rbp, rsp; mov [rbp-8], rdi; mov rax, [rbp+0x10]; ret
        let code = [0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x8b, 0x45, 0x10, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        let spill = found.get(&0x1004).expect("spill");
        assert!(spill.note.contains("LOCAL.1"), "{}", spill.note);
        assert!(!spill.note.contains("ARG."), "{}", spill.note);
        let arg = found.get(&0x1008).expect("stack arg");
        assert!(arg.note.contains("ARG.1"), "{}", arg.note);
        assert!(arg.note.contains("stack rsp+0x8"), "{}", arg.note);
    }

    #[test]
    fn omitted_frame_pointer_names_a_local_from_rsp() {
        // sub rsp, 0xe8; mov [rsp+0xd8], rax; mov eax, [rsp+0x10]; add rsp, 0xe8; ret
        let code = [
            0x48, 0x81, 0xec, 0xe8, 0x00, 0x00, 0x00, 0x48, 0x89, 0x84, 0x24, 0xd8, 0x00, 0x00, 0x00, 0x8b,
            0x44, 0x24, 0x10, 0x48, 0x81, 0xc4, 0xe8, 0x00, 0x00, 0x00, 0xc3,
        ];
        let found = predict(&code, 0x1000, &[]);
        let canary = found.get(&0x1007).expect("canary");
        assert!(canary.note.contains("LOCAL.1"), "{}", canary.note);
        assert!(canary.note.contains("stack rsp-0x10"), "{}", canary.note);
        let cell = found.get(&0x100f).expect("cells[0]");
        assert!(cell.note.contains("LOCAL.26"), "{}", cell.note);
        assert!(cell.note.contains("stack rsp-0xd8"), "{}", cell.note);
    }

    #[test]
    fn predicted_stack_pointer_keeps_the_offset_and_the_name() {
        // sub rsp, 0x28; lea rdi, [rsp]; call helper; ret; helper: ret
        let code = [
            0x48, 0x83, 0xec, 0x28, 0x48, 0x8d, 0x3c, 0x24, 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3,
        ];
        let found = predict(&code, 0x1000, &[]);
        let call = found.get(&0x1008).expect("call");
        assert_eq!(call.args[0], Some(Value::Stack(-0x28)));
        assert_eq!(show_value(Value::Stack(-0x28)), "rsp-0x28 LOCAL.4");
    }
}
