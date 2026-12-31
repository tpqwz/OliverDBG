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
    /// Predicted stack arguments at a call. Index 0 is the seventh integer argument.
    pub stack_args: [Option<Value>; 4],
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
    let stack_args = [None; 4];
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
        stack_args,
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

/// Guessed integer argument count for each procedure start.
/// The count comes from SysV argument registers the callee reads or spills,
/// and from `ARG.n` slots it reads. A register argument is not `ARG.n`.
/// The first stack argument is the seventh integer argument.
pub fn guess_arities(
    bytes: &[u8],
    base: u64,
    starts: &[u64],
    sites: &HashMap<u64, Site>,
) -> HashMap<u64, usize> {
    let map = decode_map(bytes, base);
    if map.is_empty() {
        return HashMap::new();
    }
    let end = base.saturating_add(bytes.len() as u64);
    let procs = procedure_starts(&map, base, end, starts);
    let mut out = HashMap::new();
    for (index, start) in procs.iter().copied().enumerate() {
        let limit = procs.get(index + 1).copied().unwrap_or(end);
        out.insert(start, guess_proc(&map, start, limit, sites));
    }
    out
}

fn guess_proc(map: &BTreeMap<u64, Instruction>, start: u64, limit: u64, sites: &HashMap<u64, Site>) -> usize {
    let reach = reachable(map, start, limit);
    if reach.is_empty() {
        return 0;
    }
    let mut incoming: HashMap<u64, [bool; 6]> = HashMap::new();
    incoming.insert(start, [true; 6]);
    let mut work = VecDeque::from([start]);
    let mut visits: HashMap<u64, usize> = HashMap::new();
    let mut used = [false; 6];
    let mut max_stack = 0u32;
    while let Some(addr) = work.pop_front() {
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        let seen = visits.entry(addr).or_insert(0);
        if *seen >= MAX_VISITS {
            continue;
        }
        *seen += 1;
        let Some(pristine) = incoming.get(&addr).copied() else {
            continue;
        };
        for index in explicit_reads(insn) {
            if let Some(slot) = sysv_slot(index) {
                if pristine[slot] {
                    used[slot] = true;
                }
            }
        }
        if let Some(n) = arg_slot_read(sites.get(&addr), insn) {
            max_stack = max_stack.max(n);
        }
        let next = after_arg_write(pristine, insn);
        for succ in successors(insn) {
            if !reach.contains(&succ) {
                continue;
            }
            let merged = match incoming.get(&succ) {
                Some(have) => {
                    let mut out = *have;
                    for slot in 0..6 {
                        out[slot] = have[slot] || next[slot];
                    }
                    out
                }
                None => next,
            };
            if incoming.get(&succ) != Some(&merged) {
                incoming.insert(succ, merged);
                work.push_back(succ);
            }
        }
    }
    let mut registers = 0usize;
    for (slot, seen) in used.iter().copied().enumerate() {
        if seen {
            registers = slot + 1;
        }
    }
    let stacked = if max_stack == 0 { 0 } else { 6 + max_stack as usize };
    registers.max(stacked)
}

/// Incoming argument index held by each procedure that passes one of those
/// arguments as the format of `printf`, `sprintf`, `fprintf`, or `snprintf`.
/// A spilled argument counts when a later load still carries that same value
/// into the format register. Disagreeing calls leave the procedure unmarked.
pub fn guess_formats(
    bytes: &[u8],
    base: u64,
    starts: &[u64],
    sites: &HashMap<u64, Site>,
    mut name_of: impl FnMut(u64) -> Option<String>,
) -> HashMap<u64, usize> {
    let map = decode_map(bytes, base);
    if map.is_empty() {
        return HashMap::new();
    }
    let end = base.saturating_add(bytes.len() as u64);
    let procs = procedure_starts(&map, base, end, starts);
    let mut out = HashMap::new();
    for (index, start) in procs.iter().copied().enumerate() {
        let limit = procs.get(index + 1).copied().unwrap_or(end);
        if let Some(slot) = format_proc(&map, start, limit, sites, &mut name_of) {
            out.insert(start, slot);
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Origins {
    gpr: [Option<u8>; GPR_COUNT],
    stack: BTreeMap<i64, u8>,
}

impl Origins {
    fn entry() -> Self {
        let mut gpr = [None; GPR_COUNT];
        const ARG: [usize; 6] = [7, 6, 2, 1, 8, 9];
        for (slot, index) in ARG.iter().copied().enumerate() {
            gpr[index] = Some(slot as u8);
        }
        let mut stack = BTreeMap::new();
        for slot in 0..4u8 {
            stack.insert(8 + i64::from(slot) * 8, 6 + slot);
        }
        Self { gpr, stack }
    }

    fn merge(self, other: Self) -> Self {
        let mut gpr = [None; GPR_COUNT];
        for index in 0..GPR_COUNT {
            if self.gpr[index] == other.gpr[index] {
                gpr[index] = self.gpr[index];
            }
        }
        let mut stack = BTreeMap::new();
        for (at, origin) in &self.stack {
            if other.stack.get(at) == Some(origin) {
                stack.insert(*at, *origin);
            }
        }
        Self { gpr, stack }
    }
}

fn format_proc(
    map: &BTreeMap<u64, Instruction>,
    start: u64,
    limit: u64,
    sites: &HashMap<u64, Site>,
    name_of: &mut impl FnMut(u64) -> Option<String>,
) -> Option<usize> {
    let reach = reachable(map, start, limit);
    if reach.is_empty() {
        return None;
    }
    let mut incoming: HashMap<u64, Origins> = HashMap::new();
    incoming.insert(start, Origins::entry());
    let mut work = VecDeque::from([start]);
    let mut visits: HashMap<u64, usize> = HashMap::new();
    let mut found: Option<usize> = None;
    while let Some(addr) = work.pop_front() {
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        let seen = visits.entry(addr).or_insert(0);
        if *seen >= MAX_VISITS {
            continue;
        }
        *seen += 1;
        let Some(state) = incoming.get(&addr).cloned() else {
            continue;
        };
        if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            if let Some(slot) = format_from_call(insn, &state, name_of) {
                match found {
                    None => found = Some(slot),
                    Some(have) if have != slot => return None,
                    Some(_) => {}
                }
            }
        }
        let next = apply_origin(state, insn, sites.get(&addr));
        for succ in successors(insn) {
            if !reach.contains(&succ) {
                continue;
            }
            let merged = match incoming.get(&succ) {
                Some(have) => have.clone().merge(next.clone()),
                None => next.clone(),
            };
            if incoming.get(&succ) != Some(&merged) {
                incoming.insert(succ, merged);
                work.push_back(succ);
            }
        }
    }
    found
}

fn format_from_call(
    insn: &Instruction,
    state: &Origins,
    name_of: &mut impl FnMut(u64) -> Option<String>,
) -> Option<usize> {
    if insn.flow_control() != FlowControl::Call {
        return None;
    }
    let target = insn.near_branch_target();
    if target == 0 {
        return None;
    }
    let name = name_of(target)?;
    let slot = crate::apilib::printf_format_slot(&name)?;
    origin_arg(state, slot).map(|origin| origin as usize)
}

fn origin_arg(state: &Origins, slot: usize) -> Option<u8> {
    const ARG: [usize; 6] = [7, 6, 2, 1, 8, 9];
    if slot < 6 {
        state.gpr[ARG[slot]]
    } else {
        state.stack.get(&(8 + (slot as i64 - 6) * 8)).copied()
    }
}

fn apply_origin(mut state: Origins, insn: &Instruction, site: Option<&Site>) -> Origins {
    if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall)
        || insn.mnemonic() == Mnemonic::Syscall
    {
        for index in [0usize, 1, 2, 6, 7, 8, 9, 10, 11] {
            state.gpr[index] = None;
        }
        return state;
    }
    match insn.mnemonic() {
        Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd => {
            apply_origin_mov(&mut state, insn, site);
        }
        Mnemonic::Push => apply_origin_push(&mut state, insn, site),
        Mnemonic::Pop => apply_origin_pop(&mut state, insn, site),
        Mnemonic::Lea | Mnemonic::Xor | Mnemonic::Add | Mnemonic::Sub | Mnemonic::Inc | Mnemonic::Dec => {
            clear_written(&mut state, insn);
        }
        Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Pause => {}
        Mnemonic::Cmp | Mnemonic::Test | Mnemonic::Jmp | Mnemonic::Ret | Mnemonic::Leave => {}
        _ if matches!(insn.flow_control(), FlowControl::ConditionalBranch) => {}
        _ => clear_written(&mut state, insn),
    }
    state
}

fn apply_origin_mov(state: &mut Origins, insn: &Instruction, site: Option<&Site>) {
    if insn.op_kind(0) == OpKind::Register {
        let Some(dest) = gpr_index(insn.op_register(0)) else {
            return;
        };
        let origin = match insn.op_kind(1) {
            OpKind::Register => gpr_index(insn.op_register(1)).and_then(|src| state.gpr[src]),
            OpKind::Memory => load_origin(state, insn, site),
            _ => None,
        };
        state.gpr[dest] = origin;
        return;
    }
    if insn.op_kind(0) == OpKind::Memory {
        store_origin(state, insn, site, register_origin(state, insn, 1));
    }
}

fn apply_origin_push(state: &mut Origins, insn: &Instruction, site: Option<&Site>) {
    let origin = if insn.op_count() > 0 && insn.op_kind(0) == OpKind::Register {
        gpr_index(insn.op_register(0)).and_then(|index| state.gpr[index])
    } else {
        None
    };
    if let Some(off) = site.and_then(|site| site.rsp) {
        let at = off.wrapping_sub(8);
        match origin {
            Some(value) => {
                state.stack.insert(at, value);
            }
            None => {
                state.stack.remove(&at);
            }
        }
    }
}

fn apply_origin_pop(state: &mut Origins, insn: &Instruction, site: Option<&Site>) {
    let origin = site
        .and_then(|site| site.rsp)
        .and_then(|off| state.stack.get(&off).copied());
    if insn.op_count() > 0 && insn.op_kind(0) == OpKind::Register {
        if let Some(dest) = gpr_index(insn.op_register(0)) {
            state.gpr[dest] = origin;
        }
    }
}

fn load_origin(state: &Origins, insn: &Instruction, site: Option<&Site>) -> Option<u8> {
    let at = site.and_then(|site| site_stack_offset(site, insn))?;
    state
        .stack
        .get(&at)
        .copied()
        .or_else(|| state.stack.get(&slot_base(at)).copied())
}

fn store_origin(state: &mut Origins, insn: &Instruction, site: Option<&Site>, origin: Option<u8>) {
    let Some(at) = site.and_then(|site| site_stack_offset(site, insn)) else {
        return;
    };
    match origin {
        Some(value) => {
            state.stack.insert(at, value);
        }
        None => {
            state.stack.remove(&at);
        }
    }
}

fn register_origin(state: &Origins, insn: &Instruction, op: u32) -> Option<u8> {
    if insn.op_count() > op && insn.op_kind(op) == OpKind::Register {
        gpr_index(insn.op_register(op)).and_then(|index| state.gpr[index])
    } else {
        None
    }
}

fn clear_written(state: &mut Origins, insn: &Instruction) {
    for (index, _) in write_names(insn) {
        state.gpr[index] = None;
    }
}

fn after_arg_write(mut pristine: [bool; 6], insn: &Instruction) -> [bool; 6] {
    if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) || insn.mnemonic() == Mnemonic::Syscall {
        return [false; 6];
    }
    for (index, _) in write_names(insn) {
        if let Some(slot) = sysv_slot(index) {
            pristine[slot] = false;
        }
    }
    pristine
}

fn explicit_reads(insn: &Instruction) -> Vec<usize> {
    let mut out = Vec::new();
    let mut seen = [false; GPR_COUNT];
    let mut push = |reg: Register, out: &mut Vec<usize>| {
        if let Some(index) = gpr_index(reg) {
            if !seen[index] {
                seen[index] = true;
                out.push(index);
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
    out
}

/// Highest `ARG.n` this instruction reads, when the stack offset is known.
fn arg_slot_read(site: Option<&Site>, insn: &Instruction) -> Option<u32> {
    let site = site?;
    if insn.mnemonic() == Mnemonic::Lea {
        return None;
    }
    if !memory_is_read(insn) {
        return None;
    }
    let at = site_stack_offset(site, insn)?;
    let base = slot_base(at);
    if base >= 8 {
        Some((base / 8) as u32)
    } else {
        None
    }
}

fn memory_is_read(insn: &Instruction) -> bool {
    let mut saw = false;
    for op in 0..insn.op_count() {
        if insn.op_kind(op) != OpKind::Memory || insn.is_ip_rel_memory_operand() {
            continue;
        }
        saw = true;
        if op == 0
            && matches!(
                insn.mnemonic(),
                Mnemonic::Mov | Mnemonic::Movzx | Mnemonic::Movsx | Mnemonic::Movsxd
            )
        {
            return false;
        }
    }
    saw
}

/// Stack offset this instruction reads or writes, measured from procedure-entry `rsp`.
pub fn insn_stack_offset(site: &Site, bytes: &[u8], ip: u64) -> Option<i64> {
    if bytes.is_empty() {
        return None;
    }
    let insn = Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE).decode();
    if insn.is_invalid() {
        return None;
    }
    site_stack_offset(site, &insn)
}

fn site_stack_offset(site: &Site, insn: &Instruction) -> Option<i64> {
    for op in 0..insn.op_count() {
        if insn.op_kind(op) != OpKind::Memory || insn.is_ip_rel_memory_operand() {
            continue;
        }
        if insn.memory_index() != Register::None {
            continue;
        }
        let base = insn.memory_base();
        let off = if base == Register::RSP || base == Register::ESP {
            site.rsp?
        } else if base == Register::RBP || base == Register::EBP {
            site.rbp?
        } else {
            continue;
        };
        let disp = insn.memory_displacement64() as i64;
        return Some(off.wrapping_add(disp));
    }
    None
}

/// Record predicted stack arguments on calls whose callee takes more than six integers.
/// Only those caller procedures are walked again, so the register prediction stays cheap.
pub fn fill_stack_args(
    bytes: &[u8],
    base: u64,
    starts: &[u64],
    sites: &mut HashMap<u64, Site>,
    arities: &HashMap<u64, usize>,
) {
    let map = decode_map(bytes, base);
    if map.is_empty() {
        return;
    }
    let end = base.saturating_add(bytes.len() as u64);
    let procs = procedure_starts(&map, base, end, starts);
    for (index, start) in procs.iter().copied().enumerate() {
        let limit = procs.get(index + 1).copied().unwrap_or(end);
        if !procedure_needs_stack_args(&map, start, limit, arities) {
            continue;
        }
        for (addr, stack_args) in stack_args_in_proc(&map, start, limit) {
            if let Some(site) = sites.get_mut(&addr) {
                site.stack_args = stack_args;
            }
        }
    }
}

fn procedure_needs_stack_args(
    map: &BTreeMap<u64, Instruction>,
    start: u64,
    limit: u64,
    arities: &HashMap<u64, usize>,
) -> bool {
    for addr in reachable(map, start, limit) {
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        if !matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            continue;
        }
        let target = insn.near_branch_target();
        if arities.get(&target).copied().unwrap_or(0) > 6 {
            return true;
        }
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct StackState {
    regs: State,
    stack: BTreeMap<i64, Slot>,
}

impl StackState {
    fn entry() -> Self {
        Self {
            regs: State::entry(),
            stack: BTreeMap::new(),
        }
    }

    fn merge(self, other: Self) -> Self {
        let regs = self.regs.merge(other.regs);
        let mut stack = self.stack;
        let keys: BTreeSet<i64> = stack.keys().chain(other.stack.keys()).copied().collect();
        for key in keys {
            let left = stack.get(&key).copied().unwrap_or(Slot::Unknown);
            let right = other.stack.get(&key).copied().unwrap_or(Slot::Unknown);
            if left != right {
                stack.insert(key, Slot::Unknown);
            }
        }
        Self { regs, stack }
    }
}

fn stack_args_in_proc(map: &BTreeMap<u64, Instruction>, start: u64, limit: u64) -> Vec<(u64, [Option<Value>; 4])> {
    let reach = reachable(map, start, limit);
    if reach.is_empty() {
        return Vec::new();
    }
    let mut incoming: HashMap<u64, StackState> = HashMap::new();
    incoming.insert(start, StackState::entry());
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
        let Some(state) = incoming.get(&addr).cloned() else {
            continue;
        };
        let next_state = apply_stack(state, insn);
        for succ in successors(insn) {
            if !reach.contains(&succ) {
                continue;
            }
            let merged = match incoming.get(&succ) {
                Some(have) => have.clone().merge(next_state.clone()),
                None => next_state.clone(),
            };
            if incoming.get(&succ) != Some(&merged) {
                incoming.insert(succ, merged);
                work.push_back(succ);
            }
        }
    }
    let mut out = Vec::new();
    for addr in reach {
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        if !matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
            continue;
        }
        let Some(state) = incoming.get(&addr) else {
            continue;
        };
        let mut stack_args = [None; 4];
        if let Slot::Known(Value::Stack(rsp)) = state.regs.gpr[4] {
            for (index, slot) in stack_args.iter_mut().enumerate() {
                let at = slot_base(rsp.wrapping_add((index as i64).wrapping_mul(8)));
                if let Some(Slot::Known(value)) = state.stack.get(&at).copied() {
                    *slot = Some(value);
                }
            }
        }
        out.push((addr, stack_args));
    }
    out
}

fn apply_stack(mut state: StackState, insn: &Instruction) -> StackState {
    let before = state.regs;
    if insn.mnemonic() == Mnemonic::Push {
        let value = pushed_slot(&before, insn);
        state.regs = apply(before, insn);
        if let Slot::Known(Value::Stack(off)) = state.regs.gpr[4] {
            state.stack.insert(slot_base(off), value);
        }
        return state;
    }
    if insn.mnemonic() == Mnemonic::Pop {
        if let Slot::Known(Value::Stack(off)) = before.gpr[4] {
            state.stack.insert(slot_base(off), Slot::Unknown);
        }
        state.regs = apply(before, insn);
        return state;
    }
    if insn.mnemonic() == Mnemonic::Mov && insn.op_kind(0) == OpKind::Memory {
        if let Some(at) = stack_offset(&before, insn) {
            let value = stored_slot(&before, insn);
            state.stack.insert(slot_base(at), value);
        }
    }
    state.regs = apply(before, insn);
    state
}

fn pushed_slot(state: &State, insn: &Instruction) -> Slot {
    if insn.op_count() == 0 {
        return Slot::Unknown;
    }
    match insn.op_kind(0) {
        kind if is_immediate(kind) => Slot::Known(Value::Const(signed_imm(insn, 0) as u64)),
        OpKind::Register => gpr_index(insn.op_register(0))
            .map(|index| state.gpr[index])
            .unwrap_or(Slot::Unknown),
        _ => Slot::Unknown,
    }
}

fn stored_slot(state: &State, insn: &Instruction) -> Slot {
    if insn.op_count() > 1 && is_immediate(insn.op_kind(1)) {
        return Slot::Known(Value::Const(insn.immediate(1)));
    }
    if insn.op_count() > 1 && insn.op_kind(1) == OpKind::Register {
        return gpr_index(insn.op_register(1))
            .map(|index| state.gpr[index])
            .unwrap_or(Slot::Unknown);
    }
    Slot::Unknown
}

fn stack_offset(state: &State, insn: &Instruction) -> Option<i64> {
    for op in 0..insn.op_count() {
        if insn.op_kind(op) != OpKind::Memory || insn.is_ip_rel_memory_operand() {
            continue;
        }
        if insn.memory_index() != Register::None {
            continue;
        }
        let Some(index) = gpr_index(insn.memory_base()) else {
            continue;
        };
        let Slot::Known(Value::Stack(off)) = state.gpr[index] else {
            continue;
        };
        let disp = insn.memory_displacement64() as i64;
        return Some(off.wrapping_add(disp));
    }
    None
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

/// Register calls whose target is an import loaded from a GOT slot.
/// The walk follows a register copy and a local store and reload of that
/// same pointer. Any other memory load leaves the pointer unknown, so a
/// spilled format string or a returned handle stays unnamed.
pub fn got_register_calls(
    bytes: &[u8],
    base: u64,
    starts: &[u64],
    got_name: impl Fn(u64) -> Option<String>,
) -> HashMap<u64, String> {
    let map = decode_map(bytes, base);
    if map.is_empty() {
        return HashMap::new();
    }
    let end = base.saturating_add(bytes.len() as u64);
    let procs = procedure_starts(&map, base, end, starts);
    let mut out = HashMap::new();
    for (index, start) in procs.iter().copied().enumerate() {
        let limit = procs.get(index + 1).copied().unwrap_or(end);
        for (addr, name) in got_calls_in_proc(&map, start, limit, &got_name) {
            out.insert(addr, name);
        }
    }
    out
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct ImportState {
    gpr: [Option<String>; GPR_COUNT],
    rsp: Option<i64>,
    rbp: Option<i64>,
    slots: BTreeMap<i64, String>,
}

impl ImportState {
    fn entry() -> Self {
        Self {
            gpr: Default::default(),
            rsp: Some(0),
            rbp: None,
            slots: BTreeMap::new(),
        }
    }

    fn merge(self, other: Self) -> Self {
        let mut out = self;
        for index in 0..GPR_COUNT {
            if out.gpr[index] != other.gpr[index] {
                out.gpr[index] = None;
            }
        }
        if out.rsp != other.rsp {
            out.rsp = None;
        }
        if out.rbp != other.rbp {
            out.rbp = None;
        }
        out.slots.retain(|off, name| other.slots.get(off) == Some(name));
        out
    }
}

fn got_calls_in_proc(
    map: &BTreeMap<u64, Instruction>,
    start: u64,
    limit: u64,
    got_name: &impl Fn(u64) -> Option<String>,
) -> Vec<(u64, String)> {
    let reach = reachable(map, start, limit);
    if reach.is_empty() {
        return Vec::new();
    }
    let mut incoming: HashMap<u64, ImportState> = HashMap::new();
    incoming.insert(start, ImportState::entry());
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
        let Some(state) = incoming.get(&addr).cloned() else {
            continue;
        };
        let next_state = apply_import(state, insn, got_name);
        for succ in successors(insn) {
            if !reach.contains(&succ) {
                continue;
            }
            let merged = match incoming.get(&succ) {
                Some(have) => have.clone().merge(next_state.clone()),
                None => next_state.clone(),
            };
            if incoming.get(&succ) != Some(&merged) {
                incoming.insert(succ, merged);
                work.push_back(succ);
            }
        }
    }
    let mut found = Vec::new();
    for addr in reach {
        let Some(insn) = map.get(&addr) else {
            continue;
        };
        if insn.flow_control() != FlowControl::IndirectCall {
            continue;
        }
        if insn.op_count() == 0 || insn.op_kind(0) != OpKind::Register {
            continue;
        }
        let Some(index) = gpr_index(insn.op_register(0)) else {
            continue;
        };
        let Some(state) = incoming.get(&addr) else {
            continue;
        };
        if let Some(name) = state.gpr[index].clone() {
            found.push((addr, name));
        }
    }
    found
}

fn apply_import(mut state: ImportState, insn: &Instruction, got_name: &impl Fn(u64) -> Option<String>) -> ImportState {
    if matches!(insn.flow_control(), FlowControl::Call | FlowControl::IndirectCall) {
        clobber_import_caller_saved(&mut state);
        return state;
    }
    match insn.mnemonic() {
        Mnemonic::Mov => apply_import_mov(&mut state, insn, got_name),
        Mnemonic::Push => apply_import_push(&mut state, insn),
        Mnemonic::Pop => apply_import_pop(&mut state, insn),
        Mnemonic::Leave => {
            state.rsp = state.rbp;
            state.rbp = None;
            if let Some(off) = state.rsp {
                state.rsp = Some(off.wrapping_add(8));
            }
        }
        Mnemonic::Add | Mnemonic::Sub | Mnemonic::Inc | Mnemonic::Dec => {
            apply_import_frame(&mut state, insn);
            clear_import_writes(&mut state, insn);
        }
        Mnemonic::Nop | Mnemonic::Endbr64 | Mnemonic::Endbr32 | Mnemonic::Pause => {}
        Mnemonic::Cmp | Mnemonic::Test => {}
        Mnemonic::Jmp | Mnemonic::Ret => {}
        _ if matches!(insn.flow_control(), FlowControl::ConditionalBranch) => {}
        Mnemonic::Lea => {
            apply_import_frame(&mut state, insn);
            clear_import_writes(&mut state, insn);
        }
        _ => {
            apply_import_frame(&mut state, insn);
            clear_import_writes(&mut state, insn);
        }
    }
    state
}

fn apply_import_mov(state: &mut ImportState, insn: &Instruction, got_name: &impl Fn(u64) -> Option<String>) {
    if insn.op_kind(0) == OpKind::Register {
        let dest = insn.op_register(0);
        let Some(index) = gpr_index(dest) else {
            apply_import_frame(state, insn);
            return;
        };
        let bits = dest.size() as u32 * 8;
        let held = if bits < 64 {
            None
        } else if insn.op_kind(1) == OpKind::Register {
            gpr_index(insn.op_register(1)).and_then(|src| {
                if insn.op_register(1).size() as u32 * 8 >= 64 {
                    state.gpr[src].clone()
                } else {
                    None
                }
            })
        } else if insn.op_kind(1) == OpKind::Memory {
            import_from_memory(state, insn, got_name)
        } else {
            None
        };
        if index == 4 {
            state.rsp = copy_frame(state, insn);
        } else if index == 5 {
            state.rbp = copy_frame(state, insn);
        }
        state.gpr[index] = held;
        return;
    }
    if insn.op_kind(0) == OpKind::Memory {
        if let Some(off) = import_stack_offset(state, insn) {
            let stored = if insn.op_kind(1) == OpKind::Register {
                gpr_index(insn.op_register(1)).and_then(|src| {
                    if insn.op_register(1).size() as u32 * 8 >= 64 {
                        state.gpr[src].clone()
                    } else {
                        None
                    }
                })
            } else {
                None
            };
            if let Some(name) = stored {
                state.slots.insert(off, name);
            } else {
                state.slots.remove(&off);
            }
        }
    }
}

fn import_from_memory(
    state: &ImportState,
    insn: &Instruction,
    got_name: &impl Fn(u64) -> Option<String>,
) -> Option<String> {
    if insn.is_ip_rel_memory_operand() {
        return got_name(insn.ip_rel_memory_address());
    }
    let off = import_stack_offset(state, insn)?;
    state.slots.get(&off).cloned()
}

fn import_stack_offset(state: &ImportState, insn: &Instruction) -> Option<i64> {
    if insn.is_ip_rel_memory_operand() || insn.memory_index() != Register::None {
        return None;
    }
    let base = match insn.memory_base().full_register() {
        Register::RSP => state.rsp?,
        Register::RBP => state.rbp?,
        _ => return None,
    };
    Some(base.wrapping_add(insn.memory_displacement64() as i64))
}

fn copy_frame(state: &ImportState, insn: &Instruction) -> Option<i64> {
    if insn.op_kind(1) != OpKind::Register || insn.op_register(1).size() as u32 * 8 < 64 {
        return None;
    }
    match insn.op_register(1).full_register() {
        Register::RSP => state.rsp,
        Register::RBP => state.rbp,
        _ => None,
    }
}

fn apply_import_push(state: &mut ImportState, insn: &Instruction) {
    state.rsp = state.rsp.map(|off| off.wrapping_sub(8));
    let Some(off) = state.rsp else {
        return;
    };
    let held = if insn.op_count() > 0 && insn.op_kind(0) == OpKind::Register {
        gpr_index(insn.op_register(0)).and_then(|index| state.gpr[index].clone())
    } else {
        None
    };
    if let Some(name) = held {
        state.slots.insert(off, name);
    } else {
        state.slots.remove(&off);
    }
}

fn apply_import_pop(state: &mut ImportState, insn: &Instruction) {
    let held = state.rsp.and_then(|off| state.slots.get(&off).cloned());
    if insn.op_count() > 0 && insn.op_kind(0) == OpKind::Register {
        if let Some(index) = gpr_index(insn.op_register(0)) {
            if index == 4 {
                state.rsp = state.rsp.map(|off| off.wrapping_add(8));
                state.gpr[4] = None;
                return;
            }
            if index == 5 {
                state.rbp = None;
            }
            state.gpr[index] = held;
        }
    }
    state.rsp = state.rsp.map(|off| off.wrapping_add(8));
}

fn apply_import_frame(state: &mut ImportState, insn: &Instruction) {
    match insn.mnemonic() {
        Mnemonic::Push => {
            state.rsp = state.rsp.map(|off| off.wrapping_sub(8));
        }
        Mnemonic::Pop => {
            if insn.op_count() > 0 && insn.op_kind(0) == OpKind::Register {
                if let Some(index) = gpr_index(insn.op_register(0)) {
                    if index == 5 {
                        state.rbp = None;
                    }
                }
            }
            state.rsp = state.rsp.map(|off| off.wrapping_add(8));
        }
        Mnemonic::Add | Mnemonic::Sub => {
            if insn.op_kind(0) == OpKind::Register && is_immediate(insn.op_kind(1)) {
                let dest = insn.op_register(0);
                if dest.size() as u32 * 8 >= 64 {
                    let imm = signed_imm(insn, 1);
                    let delta = if insn.mnemonic() == Mnemonic::Sub {
                        imm.wrapping_neg()
                    } else {
                        imm
                    };
                    match dest.full_register() {
                        Register::RSP => {
                            state.rsp = state.rsp.map(|off| off.wrapping_add(delta));
                        }
                        Register::RBP => {
                            state.rbp = state.rbp.map(|off| off.wrapping_add(delta));
                        }
                        _ => {}
                    }
                }
            } else if insn.op_kind(0) == OpKind::Register {
                match insn.op_register(0).full_register() {
                    Register::RSP => state.rsp = None,
                    Register::RBP => state.rbp = None,
                    _ => {}
                }
            }
        }
        Mnemonic::Inc | Mnemonic::Dec => {
            if insn.op_kind(0) == OpKind::Register && insn.op_register(0).size() as u32 * 8 >= 64 {
                let delta = if insn.mnemonic() == Mnemonic::Dec { -1 } else { 1 };
                match insn.op_register(0).full_register() {
                    Register::RSP => {
                        state.rsp = state.rsp.map(|off| off.wrapping_add(delta));
                    }
                    Register::RBP => {
                        state.rbp = state.rbp.map(|off| off.wrapping_add(delta));
                    }
                    _ => {}
                }
            }
        }
        Mnemonic::Leave => {
            state.rsp = state.rbp;
            state.rbp = None;
            if let Some(off) = state.rsp {
                state.rsp = Some(off.wrapping_add(8));
            }
        }
        _ => {
            for (index, _) in write_names(insn) {
                if index == 4 && insn.mnemonic() != Mnemonic::Mov {
                    state.rsp = None;
                }
                if index == 5 && insn.mnemonic() != Mnemonic::Mov {
                    state.rbp = None;
                }
            }
        }
    }
}

fn clear_import_writes(state: &mut ImportState, insn: &Instruction) {
    for (index, _) in write_names(insn) {
        state.gpr[index] = None;
    }
}

fn clobber_import_caller_saved(state: &mut ImportState) {
    for index in [0usize, 1, 2, 6, 7, 8, 9, 10, 11] {
        state.gpr[index] = None;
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

    #[test]
    fn push_records_the_stack_argument_at_the_call() {
        // push 7; mov edi, 1; call helper; ret; helper: ret
        let code = [0x6a, 0x07, 0xbf, 0x01, 0x00, 0x00, 0x00, 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3];
        let mut found = predict(&code, 0x1000, &[]);
        let mut guessed = guess_arities(&code, 0x1000, &[], &found);
        guessed.insert(0x100d, 7);
        fill_stack_args(&code, 0x1000, &[], &mut found, &guessed);
        let call = found.get(&0x1007).expect("call");
        assert_eq!(call.args[0], Some(Value::Const(1)));
        assert_eq!(call.stack_args[0], Some(Value::Const(7)));
    }

    #[test]
    fn spilled_registers_and_a_stack_read_guess_seven_arguments() {
        // caller at 0x1000: call callee; ret
        // callee at 0x1006: push rbp; mov rbp, rsp;
        //   mov [rbp-8], rdi; mov [rbp-10], rsi; mov [rbp-18], rdx;
        //   mov [rbp-20], rcx; mov [rbp-28], r8; mov [rbp-30], r9;
        //   mov rax, [rbp+10]; ret
        let mut code = vec![0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3];
        code.extend_from_slice(&[
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0x48, 0x89, 0x75, 0xf0, 0x48, 0x89, 0x55, 0xe8,
            0x48, 0x89, 0x4d, 0xe0, 0x4c, 0x89, 0x45, 0xd8, 0x4c, 0x89, 0x4d, 0xd0, 0x48, 0x8b, 0x45, 0x10,
            0xc3,
        ]);
        let found = predict(&code, 0x1000, &[0x1006]);
        let guessed = guess_arities(&code, 0x1000, &[0x1006], &found);
        assert_eq!(guessed.get(&0x1006).copied(), Some(7));
        let spill = found.get(&0x100a).expect("spill");
        assert!(spill.note.contains("LOCAL.1"), "{}", spill.note);
        assert!(!spill.note.contains("ARG."), "{}", spill.note);
        let arg = found.get(&0x1022).expect("stack arg");
        assert!(arg.note.contains("ARG.1"), "{}", arg.note);
    }

    #[test]
    fn a_spilled_first_argument_guesses_one() {
        // push rbp; mov rbp, rsp; mov [rbp-8], rdi; ret
        let code = [0x55, 0x48, 0x89, 0xe5, 0x48, 0x89, 0x7d, 0xf8, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        let guessed = guess_arities(&code, 0x1000, &[], &found);
        assert_eq!(guessed.get(&0x1000).copied(), Some(1));
    }

    #[test]
    fn a_procedure_that_reads_no_argument_guesses_zero() {
        // push rbp; mov rbp, rsp; xor eax, eax; pop rbp; ret
        let code = [0x55, 0x48, 0x89, 0xe5, 0x31, 0xc0, 0x5d, 0xc3];
        let found = predict(&code, 0x1000, &[]);
        let guessed = guess_arities(&code, 0x1000, &[], &found);
        assert_eq!(guessed.get(&0x1000).copied(), Some(0));
    }

    #[test]
    fn a_reloaded_argument_passed_to_printf_is_the_format() {
        // gcc -O0 log_like: spill rdi and esi, reload them, call printf, ret.
        // printf sits immediately after the ret.
        let code = vec![
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x89, 0x7d, 0xf8, 0x89, 0x75, 0xf4,
            0x8b, 0x55, 0xf4, 0x48, 0x8b, 0x45, 0xf8, 0x89, 0xd6, 0x48, 0x89, 0xc7, 0xb8, 0x00, 0x00,
            0x00, 0x00, 0xe8, 0x02, 0x00, 0x00, 0x00, 0xc9, 0xc3, 0xc3,
        ];
        let printf = 0x1000 + (code.len() as u64) - 1;
        let found = predict(&code, 0x1000, &[]);
        let guessed = guess_formats(&code, 0x1000, &[], &found, |addr| {
            (addr == printf).then(|| "printf".into())
        });
        assert_eq!(guessed.get(&0x1000).copied(), Some(0));
    }

    #[test]
    fn a_constant_printf_format_does_not_mark_the_caller() {
        // lea rdi, [rip+fmt]; call printf; ret; printf: ret
        let code = [
            0x48, 0x8d, 0x3d, 0x06, 0x00, 0x00, 0x00, 0xe8, 0x01, 0x00, 0x00, 0x00, 0xc3, 0xc3,
        ];
        let found = predict(&code, 0x1000, &[]);
        let guessed = guess_formats(&code, 0x1000, &[], &found, |addr| {
            (addr == 0x100d).then(|| "printf".into())
        });
        assert_eq!(guessed.get(&0x1000).copied(), None);
    }

    fn named_slot(slot: u64) -> impl Fn(u64) -> Option<String> {
        move |addr| (addr == slot).then(|| "usleep".into())
    }

    #[test]
    fn a_got_load_names_the_following_register_call() {
        // mov rax, [rip+0]; mov edi, 0x1234; call rax; ret
        let code = [0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00, 0xbf, 0x34, 0x12, 0x00, 0x00, 0xff, 0xd0, 0xc3];
        let found = got_register_calls(&code, 0x1000, &[], named_slot(0x1007));
        assert_eq!(found.get(&0x100c).map(String::as_str), Some("usleep"));
    }

    #[test]
    fn a_got_pointer_copied_to_another_register_still_names_the_call() {
        // mov rax, [rip+0]; mov rbx, rax; call rbx; ret
        let code = [0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0xc3, 0xff, 0xd3, 0xc3];
        let found = got_register_calls(&code, 0x1000, &[], named_slot(0x1007));
        assert_eq!(found.get(&0x100a).map(String::as_str), Some("usleep"));
    }

    #[test]
    fn a_got_pointer_spilled_to_a_local_and_reloaded_names_the_call() {
        // push rbp; mov rbp, rsp; sub rsp, 0x10; mov rax, [rip+0];
        // mov [rbp-8], rax; mov rax, [rbp-8]; mov edi, 0x1234; call rax; leave; ret
        let code = [
            0x55, 0x48, 0x89, 0xe5, 0x48, 0x83, 0xec, 0x10, 0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00, 0x48,
            0x89, 0x45, 0xf8, 0x48, 0x8b, 0x45, 0xf8, 0xbf, 0x34, 0x12, 0x00, 0x00, 0xff, 0xd0, 0xc9, 0xc3,
        ];
        let found = got_register_calls(&code, 0x1000, &[], named_slot(0x100f));
        assert_eq!(found.get(&0x101c).map(String::as_str), Some("usleep"));
    }

    #[test]
    fn a_got_pointer_spilled_on_rsp_and_reloaded_names_the_call() {
        // sub rsp, 8; mov rax, [rip+0]; mov [rsp], rax; mov rax, [rsp]; call rax; add rsp, 8; ret
        let code = [
            0x48, 0x83, 0xec, 0x08, 0x48, 0x8b, 0x05, 0x00, 0x00, 0x00, 0x00, 0x48, 0x89, 0x04, 0x24, 0x48,
            0x8b, 0x04, 0x24, 0xff, 0xd0, 0x48, 0x83, 0xc4, 0x08, 0xc3,
        ];
        let found = got_register_calls(&code, 0x1000, &[], named_slot(0x100b));
        assert_eq!(found.get(&0x1013).map(String::as_str), Some("usleep"));
    }

    #[test]
    fn a_plain_stack_load_does_not_name_the_register_call() {
        // mov rax, [rbp-8]; call rax; ret
        let code = [0x48, 0x8b, 0x45, 0xf8, 0xff, 0xd0, 0xc3];
        let found = got_register_calls(&code, 0x1000, &[], named_slot(0x2000));
        assert!(found.is_empty(), "{found:?}");
    }
}
