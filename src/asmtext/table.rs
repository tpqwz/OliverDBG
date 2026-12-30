//! Every 64-bit encoding iced-x86 knows, indexed by the mnemonic the Intel
//! formatter prints and described by the operands that formatter shows.

use iced_x86::{
    Code, CodeSize, Decoder, DecoderOptions, Encoder, FormatMnemonicOptions, Formatter, Instruction, IntelFormatter,
    MemorySizeOptions, Mnemonic, OpCodeOperandKind as K, OpKind, Register, RoundingControl,
};
use std::collections::HashMap;
use std::sync::OnceLock;

pub(super) const PROBE_IP: u64 = 0x10_0000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Slot {
    /// `shown` is the register class the formatter prints; `actual` is what the encoder takes.
    Reg { idx: u32, actual: Register, shown: Register, fixed: bool },
    /// The same register fills two operands (`imul eax,5`).
    Reg2 { actual: Register },
    Mem { kind: K },
    Imm { idx: u32, kind: K },
    Branch { kind: K },
    /// An operand the formatter adds that has one fixed value.
    Fixed(Register),
    /// AVX-512 gather/scatter mask written as an operand.
    Mask,
    /// Segment register written as an operand (`maskmovdqu xmm0,xmm1,fs`).
    Seg,
}

#[derive(Clone, Debug)]
pub(super) struct Form {
    pub proto: Instruction,
    pub slots: Vec<Slot>,
    /// Operand-size and address-size overrides the formatter prints for this form.
    pub data: u8,
    pub addr32: bool,
    /// Memory size in bytes and whether the formatter prints it by default.
    pub mem_size: usize,
    pub mem_keyword: &'static str,
    pub shows_size: bool,
    pub bcst: usize,
    pub bcst_size: usize,
    pub bcst_keyword: &'static str,
    /// A spelling the formatter does not print; printed spellings win ties.
    pub alias: bool,
}

pub(super) struct Table {
    pub forms: Vec<Form>,
    pub by_name: HashMap<String, Vec<usize>>,
    pub regs: HashMap<String, Register>,
}

pub(super) fn table() -> &'static Table {
    static TABLE: OnceLock<Table> = OnceLock::new();
    TABLE.get_or_init(build)
}

pub(super) fn reg_at(base: Register, n: usize) -> Register {
    Register::try_from(base as usize + n).unwrap_or(Register::None)
}

pub(super) fn same_class(a: Register, b: Register) -> bool {
    a != Register::None && b != Register::None && a.base() == b.base()
}

/// (class base, fixed) for a register operand kind.
fn reg_class(kind: K) -> Option<(Register, bool)> {
    use Register as R;
    Some(match kind {
        K::r8_or_mem | K::r8_reg | K::r8_opcode => (R::AL, false),
        K::r16_or_mem | K::r16_reg | K::r16_reg_mem | K::r16_rm | K::r16_opcode => (R::AX, false),
        K::r32_or_mem | K::r32_or_mem_mpx | K::r32_reg | K::r32_reg_mem | K::r32_rm | K::r32_opcode | K::r32_vvvv => {
            (R::EAX, false)
        }
        K::r64_or_mem | K::r64_or_mem_mpx | K::r64_reg | K::r64_reg_mem | K::r64_rm | K::r64_opcode | K::r64_vvvv => {
            (R::RAX, false)
        }
        K::mm_or_mem | K::mm_reg | K::mm_rm => (R::MM0, false),
        K::xmm_or_mem | K::xmm_reg | K::xmm_rm | K::xmm_vvvv | K::xmmp3_vvvv | K::xmm_is4 | K::xmm_is5 => (R::XMM0, false),
        K::ymm_or_mem | K::ymm_reg | K::ymm_rm | K::ymm_vvvv | K::ymm_is4 | K::ymm_is5 => (R::YMM0, false),
        K::zmm_or_mem | K::zmm_reg | K::zmm_rm | K::zmm_vvvv | K::zmmp3_vvvv => (R::ZMM0, false),
        K::bnd_or_mem_mpx | K::bnd_reg => (R::BND0, false),
        K::k_or_mem | K::k_reg | K::kp1_reg | K::k_rm | K::k_vvvv => (R::K0, false),
        K::tmm_reg | K::tmm_rm | K::tmm_vvvv => (R::TMM0, false),
        K::seg_reg => (R::ES, false),
        K::cr_reg => (R::CR0, false),
        K::dr_reg => (R::DR0, false),
        K::tr_reg => (R::TR0, false),
        K::sti_opcode => (R::ST0, false),
        K::es => (R::ES, true),
        K::cs => (R::CS, true),
        K::ss => (R::SS, true),
        K::ds => (R::DS, true),
        K::fs => (R::FS, true),
        K::gs => (R::GS, true),
        K::al => (R::AL, true),
        K::cl => (R::CL, true),
        K::ax => (R::AX, true),
        K::dx => (R::DX, true),
        K::eax => (R::EAX, true),
        K::rax => (R::RAX, true),
        K::st0 => (R::ST0, true),
        _ => return None,
    })
}

pub(super) fn is_rm(kind: K) -> bool {
    matches!(
        kind,
        K::r8_or_mem
            | K::r16_or_mem
            | K::r32_or_mem
            | K::r32_or_mem_mpx
            | K::r64_or_mem
            | K::r64_or_mem_mpx
            | K::mm_or_mem
            | K::xmm_or_mem
            | K::ymm_or_mem
            | K::zmm_or_mem
            | K::bnd_or_mem_mpx
            | K::k_or_mem
    )
}

pub(super) fn vsib_class(kind: K) -> Register {
    match kind {
        K::mem_vsib32x | K::mem_vsib64x => Register::XMM0,
        K::mem_vsib32y | K::mem_vsib64y => Register::YMM0,
        K::mem_vsib32z | K::mem_vsib64z => Register::ZMM0,
        _ => Register::None,
    }
}

pub(super) fn is_string_kind(kind: K) -> bool {
    matches!(kind, K::seg_rSI | K::es_rDI | K::seg_rDI | K::seg_rBX_al)
}

fn is_mem_only(kind: K) -> bool {
    matches!(kind, K::mem_offs | K::mem | K::mem_mpx | K::mem_mib | K::sibmem) || vsib_class(kind) != Register::None
}

fn imm_kind(kind: K, second: bool) -> Option<OpKind> {
    Some(match kind {
        K::imm8 if second => OpKind::Immediate8_2nd,
        K::imm8 | K::imm4_m2z | K::imm8_const_1 => OpKind::Immediate8,
        K::imm8sex16 => OpKind::Immediate8to16,
        K::imm8sex32 => OpKind::Immediate8to32,
        K::imm8sex64 => OpKind::Immediate8to64,
        K::imm16 => OpKind::Immediate16,
        K::imm32 => OpKind::Immediate32,
        K::imm32sex64 => OpKind::Immediate32to64,
        K::imm64 => OpKind::Immediate64,
        _ => return None,
    })
}

pub(super) fn set_string(insn: &mut Instruction, idx: u32, kind: K, addr32: bool) {
    let op = match (kind, addr32) {
        (K::seg_rSI, false) => OpKind::MemorySegRSI,
        (K::seg_rSI, true) => OpKind::MemorySegESI,
        (K::es_rDI, false) => OpKind::MemoryESRDI,
        (K::es_rDI, true) => OpKind::MemoryESEDI,
        (K::seg_rDI, false) => OpKind::MemorySegRDI,
        (K::seg_rDI, true) => OpKind::MemorySegEDI,
        _ => {
            insn.set_memory_base(if addr32 { Register::EBX } else { Register::RBX });
            insn.set_memory_index(Register::AL);
            insn.set_memory_index_scale(1);
            OpKind::Memory
        }
    };
    insn.set_op_kind(idx, op);
}

pub(super) fn encode(enc: &mut Encoder, insn: &Instruction, ip: u64) -> std::result::Result<Vec<u8>, String> {
    let res = enc.encode(insn, ip);
    let bytes = enc.take_buffer();
    res.map(|_| bytes).map_err(|e| e.to_string())
}

pub(super) fn decode(bytes: &[u8], ip: u64) -> Instruction {
    Decoder::with_ip(64, bytes, ip, DecoderOptions::NONE).decode()
}

/// A sample instruction for `code`.
fn prototype(code: Code, use_mem: bool, imm: u8, same_reg: bool) -> Option<Instruction> {
    let info = code.op_code();
    let mut insn = Instruction::default();
    insn.set_code(code);
    insn.set_code_size(CodeSize::Code64);
    let mut seen_imm = false;
    let mut used_mem = false;
    let kinds = info.op_kinds();
    let addr_reg = if kinds.contains(&K::r32_reg_mem) { Register::ECX } else { Register::RCX };
    for (i, &kind) in kinds.iter().enumerate() {
        let idx = i as u32;
        if is_mem_only(kind) || (use_mem && is_rm(kind)) {
            used_mem = true;
            insn.set_op_kind(idx, OpKind::Memory);
            if kind == K::mem_offs {
                insn.set_memory_displ_size(8);
                insn.set_memory_displacement64(0x2000);
            } else {
                insn.set_memory_base(addr_reg);
                let v = vsib_class(kind);
                if v != Register::None {
                    insn.set_memory_index(reg_at(v, 6));
                } else if matches!(kind, K::sibmem | K::mem_mib) {
                    insn.set_memory_index(Register::RDX);
                }
            }
        } else if is_string_kind(kind) {
            set_string(&mut insn, idx, kind, false);
        } else if let Some((base, fixed)) = reg_class(kind) {
            let reg = if fixed {
                base
            } else if kind == K::xmmp3_vvvv || kind == K::zmmp3_vvvv {
                reg_at(base, 4)
            } else if same_reg {
                reg_at(base, 1)
            } else if base == Register::ST0 {
                Register::ST2
            } else if base == Register::BND0 {
                reg_at(base, i % 4)
            } else if base == Register::ES {
                Register::DS
            } else if base == Register::CR0 || base == Register::DR0 {
                reg_at(base, 2)
            } else if base == Register::TR0 {
                reg_at(base, 6)
            } else if base == Register::K0 {
                reg_at(base, 2 + i)
            } else if base == Register::AL {
                reg_at(base, 1 + i % 3)
            } else {
                reg_at(base, 1 + i)
            };
            insn.set_op_kind(idx, OpKind::Register);
            insn.set_op_register(idx, reg);
        } else if let Some(op) = imm_kind(kind, seen_imm) {
            insn.set_op_kind(idx, op);
            let v = if kind == K::imm8_const_1 { 1 } else { imm };
            match op {
                OpKind::Immediate8_2nd => insn.set_immediate8_2nd(v),
                OpKind::Immediate64 => insn.set_immediate64(v as u64),
                _ => insn.set_immediate32(v as u32),
            }
            seen_imm = true;
        } else if matches!(kind, K::br64_1 | K::br64_4 | K::xbegin_2 | K::xbegin_4) {
            insn.set_op_kind(idx, OpKind::NearBranch64);
            insn.set_near_branch64(PROBE_IP + 0x10);
        } else {
            return None;
        }
    }
    if use_mem && !used_mem {
        return None;
    }
    if info.require_op_mask_register() {
        insn.set_op_mask(Register::K1);
    }
    if info.can_use_rounding_control() && !used_mem {
        insn.set_rounding_control(RoundingControl::RoundToNearest);
    } else if info.can_suppress_all_exceptions() && !used_mem && format!("{code:?}").ends_with("_sae") {
        insn.set_suppress_all_exceptions(true);
    }
    Some(insn)
}

fn keyword(text: &str) -> &'static str {
    let word = text.split_whitespace().next().unwrap_or("");
    const WORDS: [&str; 14] = [
        "byte", "word", "dword", "qword", "fword", "tbyte", "xmmword", "ymmword", "zmmword", "fpuenv14", "fpuenv28",
        "fpustate94", "fpustate108", "mem384",
    ];
    WORDS.iter().copied().find(|w| *w == word).unwrap_or("")
}

struct Builder {
    t: Table,
    fmt: IntelFormatter,
    plain: IntelFormatter,
    sized: IntelFormatter,
}

fn mnemonic(fmt: &mut IntelFormatter, insn: &Instruction, opts: u32) -> String {
    let mut s = String::new();
    fmt.format_mnemonic_options(insn, &mut s, opts);
    s
}

fn operand(fmt: &mut IntelFormatter, insn: &Instruction, i: u32) -> String {
    let mut s = String::new();
    let _ = fmt.format_operand(insn, &mut s, i);
    s
}

pub(super) fn lookup_reg(regs: &HashMap<String, Register>, text: &str) -> Option<Register> {
    if text.len() > 6 {
        return None;
    }
    let lower = text.to_ascii_lowercase();
    regs.get(lower.as_str()).copied()
}

impl Builder {
    fn describe(&mut self, insn: &Instruction, pseudo: bool) -> Option<(String, Form)> {
        let code = insn.code();
        let info = code.op_code();
        let fmt = if pseudo { &mut self.fmt } else { &mut self.plain };
        let name = mnemonic(fmt, insn, FormatMnemonicOptions::NO_PREFIXES);
        let prefixes = mnemonic(fmt, insn, FormatMnemonicOptions::NO_MNEMONIC);
        let mut form = Form {
            proto: *insn,
            slots: Vec::new(),
            data: if prefixes.contains("data16") { 16 } else if prefixes.contains("data64") { 64 } else { 0 },
            addr32: prefixes.contains("addr32"),
            mem_size: 0,
            mem_keyword: "",
            shows_size: false,
            bcst: 0,
            bcst_size: 0,
            bcst_keyword: "",
            alias: false,
        };
        let count = fmt.operand_count(insn);
        for i in 0..count {
            let text = operand(fmt, insn, i);
            let bare = text.split('{').next().unwrap_or("");
            let reg = lookup_reg(&self.t.regs, bare);
            let mut mapped = fmt.get_instruction_operand(insn, i).ok()?;
            // The formatter reports operand 0 for `lods` and `scas`, which show operand 1.
            if mapped == Some(0) && insn.op0_kind() == OpKind::Register && text.contains('[') {
                mapped = Some(1);
            }
            let slot = match mapped {
                Some(idx) => {
                    let kind = info.op_kind(idx);
                    match insn.op_kind(idx) {
                        OpKind::Register => {
                            let actual = insn.op_register(idx);
                            let fixed = reg_class(kind)?.1;
                            Slot::Reg { idx, actual, shown: reg.unwrap_or(actual), fixed }
                        }
                        OpKind::NearBranch64 => Slot::Branch { kind },
                        op if op as u32 >= OpKind::MemorySegSI as u32 => {
                            form.mem_size = insn.memory_size().size();
                            form.shows_size = !keyword(&text).is_empty();
                            form.mem_keyword = keyword(&operand(&mut self.sized, insn, i));
                            if info.can_broadcast() {
                                let b = info.broadcast_memory_size();
                                form.bcst_size = b.element_size();
                                let mut probe = *insn;
                                probe.set_is_broadcast(true);
                                let shown = operand(&mut self.sized, &probe, i);
                                form.bcst_keyword = keyword(&shown);
                                form.bcst = shown
                                    .rsplit_once("{1to")
                                    .and_then(|(_, n)| n.trim_end_matches('}').parse().ok())
                                    .unwrap_or(0);
                            }
                            Slot::Mem { kind }
                        }
                        _ => Slot::Imm { idx, kind },
                    }
                }
                None => {
                    let reg = reg?;
                    if code.mnemonic() == Mnemonic::Imul {
                        Slot::Reg2 { actual: insn.op_register(0) }
                    } else if reg.is_k() && insn.op_mask() == reg {
                        Slot::Mask
                    } else if reg.is_segment_register() && insn.segment_prefix() == reg {
                        Slot::Seg
                    } else {
                        Slot::Fixed(reg)
                    }
                }
            };
            form.slots.push(slot);
        }
        Some((name, form))
    }

    fn add(&mut self, name: &str, form: Form) {
        let id = self.t.forms.len();
        self.t.forms.push(form);
        self.t.by_name.entry(name.to_string()).or_default().push(id);
    }

    fn add_variant(&mut self, insn: &Instruction) {
        let Some((name, form)) = self.describe(insn, false) else { return };
        let code = insn.code();
        let kinds = code.op_code().op_kinds();
        let count = form.slots.len();

        // Shorthand: leave out operands the encoding implies.
        let implied = |s: &Slot| matches!(s, Slot::Fixed(_) | Slot::Reg { fixed: true, .. }) || matches!(s, Slot::Mem { kind, .. } if is_string_kind(*kind));
        if count > 0 && form.slots.iter().any(implied) {
            let kept: Vec<Slot> = form.slots.iter().copied().filter(|s| !implied(s)).collect();
            let fpu = form.slots.iter().any(|s| matches!(s, Slot::Fixed(Register::ST0) | Slot::Reg { actual: Register::ST0, fixed: true, .. }));
            let stringy = kinds.iter().any(|k| is_string_kind(*k));
            let all_fixed = form.slots.iter().all(|s| matches!(s, Slot::Fixed(_)));
            if fpu || stringy || all_fixed {
                let mut short = form.clone();
                short.slots = kept;
                short.alias = true;
                self.add(&name, short);
            }
            // `lodsb al,[rsi]` and `stosb [rdi],al` spell out the accumulator.
            if stringy && kinds.len() == 2 && count == 1 {
                let full: Vec<Slot> = kinds
                    .iter()
                    .enumerate()
                    .map(|(i, &kind)| match reg_class(kind) {
                        Some((r, _)) => Slot::Reg { idx: i as u32, actual: r, shown: r, fixed: true },
                        None => Slot::Mem { kind },
                    })
                    .collect();
                if full.iter().any(|s| matches!(s, Slot::Reg { .. })) {
                    let mut long = form.clone();
                    long.slots = full;
                    long.alias = true;
                    self.add(&name, long);
                }
            }
        }
        // `shl rax` shifts by one.
        if kinds.last() == Some(&K::imm8_const_1) && count == 2 {
            let mut short = form.clone();
            short.slots.pop();
            short.alias = true;
            self.add(&name, short);
        }
        // `pblendvb xmm1,xmm2,xmm0` names the implied mask.
        if matches!(name.as_str(), "pblendvb" | "blendvps" | "blendvpd" | "sha256rnds2") && count == 2 {
            let mut long = form.clone();
            long.slots.push(Slot::Fixed(Register::XMM0));
            long.alias = true;
            self.add(&name, long);
        }
        // `loop target,ecx`.
        if code.is_loop() || code.is_loopcc() {
            let mut long = form.clone();
            long.slots.push(Slot::Fixed(if form.addr32 { Register::ECX } else { Register::RCX }));
            long.addr32 = false;
            long.alias = true;
            self.add(&name, long);
        }

        // `xchg rax,rcx` may use the short `xchg rcx,rax` encoding.
        if matches!(code, Code::Xchg_r16_AX | Code::Xchg_r32_EAX | Code::Xchg_r64_RAX) {
            let mut swapped = form.clone();
            swapped.slots.reverse();
            self.add(&name, swapped);
        }
        // `vpgatherdd zmm0{k1},[...]` writes the mask as a decorator.
        if form.slots.contains(&Slot::Mask) {
            let mut short = form.clone();
            short.slots.retain(|s| *s != Slot::Mask);
            short.alias = true;
            self.add(&name, short);
        }

        // Pseudo-ops such as `cmpltps`.
        if kinds.last() == Some(&K::imm8) {
            let mut probe = *insn;
            probe.set_immediate8(0);
            let first = mnemonic(&mut self.fmt, &probe, FormatMnemonicOptions::NO_PREFIXES);
            if first != name {
                for imm in 0..32u8 {
                    probe.set_immediate8(imm);
                    if mnemonic(&mut self.fmt, &probe, FormatMnemonicOptions::NO_PREFIXES) != name {
                        if let Some((pseudo, f)) = self.describe(&probe, true) {
                            self.add(&pseudo, f);
                        }
                    }
                }
            }
        }
        self.add(&name, form);
    }

    fn add_pseudo(&mut self, insn: &Instruction) {
        if let Some((name, form)) = self.describe(insn, true) {
            if form.slots.len() < insn.op_count() as usize {
                self.add(&name, form);
            }
        }
    }
}

fn round(enc: &mut Encoder, insn: &Instruction) -> Option<Instruction> {
    let bytes = encode(enc, insn, PROBE_IP).ok()?;
    let code = insn.code();
    if code.op_code().fwait() {
        // `fwait` followed by the no-wait form.
        let mut out = *insn;
        out.set_ip(PROBE_IP);
        out.set_len(bytes.len());
        return Some(out);
    }
    let back = decode(&bytes, PROBE_IP);
    (back.code() == code && back.len() == bytes.len()).then_some(back)
}

fn build() -> Table {
    let mut fmt = IntelFormatter::new();
    let mut regs = HashMap::new();
    for reg in Register::values() {
        if reg == Register::None || reg.size() == 0 {
            continue;
        }
        let name = fmt.format_register(reg).to_ascii_lowercase();
        if !name.is_empty() {
            regs.insert(name, reg);
        }
    }
    regs.insert("st".into(), Register::ST0);
    for i in 0..8 {
        regs.insert(format!("st{i}"), reg_at(Register::ST0, i));
    }
    for i in 8..16 {
        regs.insert(format!("r{i}l"), reg_at(Register::R8L, i - 8));
    }
    let mut plain = IntelFormatter::new();
    plain.options_mut().set_use_pseudo_ops(false);
    let mut sized = IntelFormatter::new();
    sized.options_mut().set_memory_size_options(MemorySizeOptions::Always);
    sized.options_mut().set_use_pseudo_ops(false);
    let mut b = Builder { t: Table { forms: Vec::new(), by_name: HashMap::new(), regs }, fmt, plain, sized };
    let mut enc = Encoder::new(64);

    for code in Code::values() {
        let info = code.op_code();
        if !info.is_instruction() || !info.mode64() || info.is_reserved_nop() || info.decoder_option() != 0 || code == Code::Xbegin_rel16 {
            continue;
        }
        let kinds = info.op_kinds();
        let stringy = kinds.iter().any(|k| is_string_kind(*k));
        for use_mem in [false, true] {
            if !use_mem && kinds.iter().any(|k| is_mem_only(*k)) {
                continue;
            }
            if use_mem && stringy {
                continue;
            }
            let Some(mut proto) = prototype(code, use_mem, 0x0f, false) else { continue };
            // Most EVEX codes also encode without rounding or {sae}. Keep the
            // decorator on the prototype only when the code requires it.
            let mut bare = proto;
            bare.set_rounding_control(RoundingControl::None);
            bare.set_suppress_all_exceptions(false);
            let insn = if let Some(insn) = round(&mut enc, &bare) {
                proto = bare;
                insn
            } else if let Some(insn) = round(&mut enc, &proto) {
                insn
            } else {
                continue;
            };
            b.add_variant(&insn);
            if kinds.contains(&K::sti_opcode) {
                let mut p = proto;
                for (i, k) in kinds.iter().enumerate() {
                    if *k == K::sti_opcode {
                        p.set_op_register(i as u32, Register::ST1);
                    }
                }
                if let Some(insn) = round(&mut enc, &p) {
                    b.add_pseudo(&insn);
                }
            }
            if kinds.first() == Some(&K::seg_rDI) {
                let mut p = proto;
                p.set_segment_prefix(Register::FS);
                if let Some((name, form)) = round(&mut enc, &p).and_then(|insn| b.describe(&insn, false)) {
                    b.add(&name, form);
                }
            }
            if !use_mem && code.mnemonic() == Mnemonic::Imul && kinds.len() == 3 {
                if let Some(insn) = prototype(code, false, 5, true).and_then(|p| round(&mut enc, &p)) {
                    b.add_pseudo(&insn);
                }
            }
        }
    }
    b.t
}
