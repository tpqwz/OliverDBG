use super::*;
use iced_x86::{Decoder, DecoderOptions, Formatter, IntelFormatter};
use object::{Object, ObjectSection};
use std::collections::{HashMap, HashSet};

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

const IP: u64 = 0x40_1000;

fn asm(text: &str) -> Vec<u8> {
    assemble_line(text, IP).unwrap_or_else(|e| panic!("{text}: {e}"))
}

fn show(fmt: &mut IntelFormatter, insn: &Instruction) -> String {
    let mut s = String::new();
    fmt.format(insn, &mut s);
    s
}

fn shown(text: &str) -> String {
    show(&mut IntelFormatter::new(), &decode(&asm(text), IP))
}

/// Disassembles, assembles the text, and checks the result reads the same.
fn round_trip(fmt: &mut IntelFormatter, bytes: &[u8], ip: u64) -> std::result::Result<(), String> {
    let text = show(fmt, &decode(bytes, ip));
    let got = assemble_line(&text, ip).map_err(|e| format!("{ip:#x} {text} {bytes:02x?}: {e}"))?;
    if got == bytes {
        return Ok(());
    }
    let insn = decode(&got, ip);
    let back = show(fmt, &insn);
    if back == text && insn.len() == got.len() {
        Ok(())
    } else {
        Err(format!("{ip:#x} {text} {bytes:02x?} -> {back} {got:02x?}"))
    }
}

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace().map(|b| u8::from_str_radix(b, 16).unwrap()).collect()
}

#[test]
fn known_encodings() {
    let cases = [
        // integer
        ("adc eax, ebx", "11 d8"),
        ("sbb r8, -1", "49 83 d8 ff"),
        ("add rax, 0xffffffffffffffff", "48 83 c0 ff"),
        ("add eax, 0xffffffff", "83 c0 ff"),
        ("mov al, -1", "b0 ff"),
        ("mov ax, 0x1234", "66 b8 34 12"),
        ("mov sil, 1", "40 b6 01"),
        ("mov r8b, r9b", "45 88 c8"),
        ("mov r8l, 2", "41 b0 02"),
        ("movabs rax, 1", "48 b8 01 00 00 00 00 00 00 00"),
        ("mov rax, 0x1122334455667788", "48 b8 88 77 66 55 44 33 22 11"),
        ("movzx eax, cx", "0f b7 c1"),
        ("movsx rax, byte ptr [rdi]", "48 0f be 07"),
        ("bswap ecx", "0f c9"),
        ("cdqe", "48 98"),
        ("cqo", "48 99"),
        ("div rcx", "48 f7 f1"),
        ("mul dword ptr [rax]", "f7 20"),
        ("imul rcx", "48 f7 e9"),
        ("imul eax, 5", "6b c0 05"),
        ("rol eax, 1", "d1 c0"),
        ("ror rax, cl", "48 d3 c8"),
        ("sal eax, 2", "c1 e0 02"),
        ("shld eax, ebx, 4", "0f a4 d8 04"),
        ("bt eax, 3", "0f ba e0 03"),
        ("popcnt eax, ecx", "f3 0f b8 c1"),
        ("tzcnt rax, rcx", "f3 48 0f bc c1"),
        ("xchg rax, rcx", "48 91"),
        ("cmpxchg [rdi], ecx", "0f b1 0f"),
        ("lock xadd dword ptr [rdi], eax", "f0 0f c1 07"),
        ("lock inc dword ptr [rax]", "f0 ff 00"),
        ("push 5", "6a 05"),
        ("push qword ptr [rax]", "ff 30"),
        ("pop [rax]", "8f 00"),
        ("enter 16, 0", "c8 10 00 00"),
        ("int 0x80", "cd 80"),
        ("int 3", "cc"),
        ("ud2", "0f 0b"),
        ("cpuid", "0f a2"),
        ("rdtsc", "0f 31"),
        ("mfence", "0f ae f0"),
        ("rep movsb", "f3 a4"),
        ("rep stosq", "f3 48 ab"),
        ("repe cmpsb", "f3 a6"),
        ("repne scasb al, [rdi]", "f2 ae"),
        ("lodsb", "ac"),
        ("xlat [rbx+al]", "d7"),
        ("rep ret", "f3 c3"),
        ("retn", "c3"),
        ("wait", "9b"),
        // branches
        ("jmp 0x401010", "eb 0e"),
        ("jmp near 0x401010", "e9 0b 00 00 00"),
        ("jz 0x401000", "74 fe"),
        ("jmp $", "eb fe"),
        ("js 0x402000", "0f 88 fa 0f 00 00"),
        ("loop 0x401000", "e2 fe"),
        ("jrcxz 0x401004", "e3 02"),
        ("call [rax]", "ff 10"),
        ("notrack jmp rax", "3e ff e0"),
        ("notrack jmp qword ptr [rax*8+0x1000]", "3e ff 24 c5 00 10 00 00"),
        // conditional moves and setcc
        ("cmovz eax, ecx", "0f 44 c1"),
        ("cmovl rax, [rbx]", "48 0f 4c 03"),
        ("cmovnbe cx, dx", "66 0f 47 ca"),
        ("sete al", "0f 94 c0"),
        ("setnz byte ptr [rax]", "0f 95 00"),
        ("setg [rdi+1]", "0f 9f 47 01"),
        // addressing
        ("mov eax, [rax]", "8b 00"),
        ("mov eax, [rsp]", "8b 04 24"),
        ("mov eax, [rbp]", "8b 45 00"),
        ("mov eax, [r13+r12*2-8]", "43 8b 44 65 f8"),
        ("mov eax, [rax+0x1000]", "8b 80 00 10 00 00"),
        ("mov eax, [rcx*4+0x100]", "8b 04 8d 00 01 00 00"),
        ("mov eax, [4*rcx + rax]", "8b 04 88"),
        ("mov eax, [rcx+rsp]", "8b 04 0c"),
        ("mov eax, [rip+0x10]", "8b 05 10 00 00 00"),
        ("mov dword ptr [rip-0x10], 1", "c7 05 f0 ff ff ff 01 00 00 00"),
        ("mov eax, [0x401106]", "8b 05 00 01 00 00"),
        ("mov eax, [rel 0x401106]", "8b 05 00 01 00 00"),
        ("mov eax, [abs 0x2000]", "8b 04 25 00 20 00 00"),
        ("mov rax, [0x1122334455667788]", "48 a1 88 77 66 55 44 33 22 11"),
        ("mov eax, gs:[0x10]", "65 8b 04 25 10 00 00 00"),
        ("mov eax, [fs:rax+8]", "64 8b 40 08"),
        ("mov eax, dword ptr fs:[rax]", "64 8b 00"),
        ("mov eax, [ebx+ecx*2]", "67 8b 04 4b"),
        ("MOV EAX, DWORD PTR [RBX + 8]", "8b 43 08"),
        // SSE
        ("movaps xmm0, [rax]", "0f 28 00"),
        ("movups [rax], xmm9", "44 0f 11 08"),
        ("movss xmm1, dword ptr [rsi]", "f3 0f 10 0e"),
        ("movsd xmm0, xmm1", "f2 0f 10 c1"),
        ("cvtsi2sd xmm0, edi", "f2 0f 2a c7"),
        ("cvttsd2si rax, xmm0", "f2 48 0f 2c c0"),
        ("ucomisd xmm0, xmm1", "66 0f 2e c1"),
        ("pshufd xmm0, xmm1, 0x1b", "66 0f 70 c1 1b"),
        ("pcmpeqb xmm0, xmmword ptr [rdi]", "66 0f 74 07"),
        ("pmovmskb eax, xmm0", "66 0f d7 c0"),
        ("cmpltps xmm0, xmm1", "0f c2 c1 01"),
        ("cmpps xmm0, xmm1, 1", "0f c2 c1 01"),
        ("pblendvb xmm1, xmm2, xmm0", "66 0f 38 10 ca"),
        ("movq rax, xmm0", "66 48 0f 7e c0"),
        ("paddb mm0, mm1", "0f fc c1"),
        ("emms", "0f 77"),
        // x87
        ("fld dword ptr [rax]", "d9 00"),
        ("fld tbyte ptr [rax]", "db 28"),
        ("fstp st(0)", "dd d8"),
        ("fild qword ptr [rsp]", "df 2c 24"),
        ("fadd st, st(1)", "d8 c1"),
        ("fadd st2", "d8 c2"),
        ("faddp", "de c1"),
        ("fmulp st(1), st", "de c9"),
        ("fxch st3", "d9 cb"),
        ("fucomip st, st(1)", "df e9"),
        ("fldz", "d9 ee"),
        ("fsqrt", "d9 fa"),
        ("fnstsw ax", "df e0"),
        ("finit", "9b db e3"),
        ("fcmovb st, st(1)", "da c1"),
        // AVX and AVX-512
        ("vzeroupper", "c5 f8 77"),
        ("vmovdqu ymm0, [rdi]", "c5 fe 6f 07"),
        ("vfmadd231ps ymm0, ymm1, ymm2", "c4 e2 75 b8 c2"),
        ("vgatherdps xmm0, [rax+xmm1*4], xmm2", "c4 e2 69 92 04 88"),
        ("vmovdqu64 zmm0{k1}{z}, [rax+0x40]", "62 f1 fe c9 6f 40 01"),
        ("vaddps zmm0, zmm1, dword ptr [rax]{1to16}", "62 f1 74 58 58 00"),
        ("vaddps zmm0, zmm1, [rax]", "62 f1 74 48 58 00"),
        ("vaddps zmm0, zmm1, zmm2", "62 f1 74 48 58 c2"),
        ("vaddps zmm0, zmm1, zmm2, {rz-sae}", "62 f1 74 78 58 c2"),
        ("vfmadd231ps zmm0, zmm1, zmm2", "62 f2 75 48 b8 c2"),
        ("vsqrtps zmm0, zmm1", "62 f1 7c 48 51 c1"),
        ("vmaxps zmm0, zmm1, zmm2", "62 f1 74 48 5f c2"),
        ("vmaxps zmm0, zmm1, zmm2, {sae}", "62 f1 74 18 5f c2"),
        ("vcvtps2pd zmm0, ymm1", "62 f1 7c 48 5a c1"),
        ("vaddsd xmm0{k1}, xmm1, xmm2", "62 f1 f7 09 58 c2"),
        ("vcmpgtps k1, zmm0, zmm1", "62 f1 7c 48 c2 c9 0e"),
        ("vpgatherdd zmm0{k1}, [rax+zmm1*4]", "62 f2 7d 49 90 04 88"),
        ("kmovw k1, eax", "c5 f8 92 c8"),
        ("andn eax, ecx, edx", "c4 e2 70 f2 c2"),
        // data
        ("db 0x90, 0xcc", "90 cc"),
        ("dw 0x1234", "34 12"),
        ("dd -1", "ff ff ff ff"),
        ("dq 1", "01 00 00 00 00 00 00 00"),
    ];
    let mut bad = Vec::new();
    for (text, want) in cases {
        match assemble_line(text, IP) {
            Ok(got) if got == hex(want) => {}
            other => bad.push(format!("{text}: want {want}, got {other:02x?}")),
        }
    }
    assert!(bad.is_empty(), "{}", bad.join("\n"));
}

#[test]
fn every_condition_code() {
    let conds = [
        ("o", 0x0), ("no", 0x1), ("b", 0x2), ("c", 0x2), ("nae", 0x2), ("ae", 0x3), ("nb", 0x3), ("nc", 0x3),
        ("e", 0x4), ("z", 0x4), ("ne", 0x5), ("nz", 0x5), ("be", 0x6), ("na", 0x6), ("a", 0x7), ("nbe", 0x7),
        ("s", 0x8), ("ns", 0x9), ("p", 0xa), ("pe", 0xa), ("np", 0xb), ("po", 0xb), ("l", 0xc), ("nge", 0xc),
        ("ge", 0xd), ("nl", 0xd), ("le", 0xe), ("ng", 0xe), ("g", 0xf), ("nle", 0xf),
    ];
    for (cc, n) in conds {
        assert_eq!(asm(&format!("j{cc} 0x401000")), vec![0x70 + n, 0xfe], "j{cc}");
        assert_eq!(asm(&format!("j{cc} 0x402000"))[..2], [0x0f, 0x80 + n], "j{cc}");
        assert_eq!(asm(&format!("set{cc} al")), vec![0x0f, 0x90 + n, 0xc0], "set{cc}");
        assert_eq!(asm(&format!("cmov{cc} eax, ecx")), vec![0x0f, 0x40 + n, 0xc1], "cmov{cc}");
    }
}

#[test]
fn earlier_syntax_still_works() {
    for text in [
        "mov [rax], 5", "add [rax], 1", "cmp [rax], 1", "movzx eax, [rbx]", "fld [rax]", "fld st, qword ptr [rax]",
        "nop [rax]", "nop [rax+rax]", "sub r8,fs:[28h]", "mov edi, 4e20", "mov edi, ff", "mov edi, 0n10",
        "jmp short 0x401010", "call near 0x401010", "retn 8", "pushfq", "popfq", "hlt", "cld", "pause",
    ] {
        asm(text);
    }
    assert_eq!(asm("mov edi, 10"), asm("mov edi, 0xa"));
    assert_eq!(asm("mov edi, ff"), asm("mov edi, 0xff"));
    assert_eq!(shown("mov [rax], 5"), "mov qword ptr [rax],5");
    assert_eq!(shown("movzx eax, [rbx]"), "movzx eax,byte ptr [rbx]");
}

#[test]
fn symbols_in_operands() {
    let resolve = |name: &str| match name {
        "Target" => Some(IP + 0x100),
        "data_tab" => Some(0x2000),
        "add" => Some(IP + 0x200),
        "ns::func(int, char)" => Some(IP + 0x300),
        "loop.c:11" => Some(IP + 0x40),
        _ => None,
    };
    let same = |sym: &str, num: &str| {
        let got = assemble_with(sym, IP, &resolve).unwrap_or_else(|e| panic!("{sym}: {e}"));
        assert_eq!(got, asm(num), "{sym}");
    };
    same("call Target", "call 0x401100");
    same("jne Target+0x10", "jne 0x401110");
    same("jmp Target - 4", "jmp 0x4010fc");
    same("call add", "call 0x401200");
    same("call ns::func(int, char)", "call 0x401300");
    same("call 'Target'", "call 0x401100");
    same("jmp loop.c:11", "jmp 0x401040");
    same("mov rax, Target", "mov rax, 0x401100");
    same("mov rax, offset Target", "mov rax, 0x401100");
    same("lea rdi, [Target+8]", "lea rdi, [0x401108]");
    same("mov eax, dword ptr [Target]", "mov eax, dword ptr [0x401100]");
    same("mov eax, dword ptr Target", "mov eax, dword ptr [0x401100]");
    same("mov eax, [rip+Target]", "mov eax, [0x401100]");
    same("mov eax, [rbx+data_tab]", "mov eax, [rbx+0x2000]");
    same("jmp [rcx*8+data_tab]", "jmp [rcx*8+0x2000]");
    same("dq Target", "dq 0x401100");
    let e = assemble_with("call target", IP, &resolve).unwrap_err().to_string();
    assert!(e.contains("unknown symbol target"), "{e}");
}

#[test]
fn bad_input_is_refused() {
    for text in [
        "", "frobnicate eax", "mov", "mov eax,", "mov eax, rbx", "mov al, 0x100", "add rax, 0x100000000",
        "mov [rax], [rbx]", "sub [rax], 1", "mov eax, [rax+rcx*3]", "mov eax, [rax+rsp*2]", "mov eax, [rip+rcx]",
        "mov eax, [rax+ecx]", "mov eax, [ax]", "mov eax, [rax", "mov eax, []", "mov eax, [rax+]", "mov ah, sil",
        "lock mov [rax], eax", "lock add eax, 1", "rep nop", "notrack nop", "lock", "jmp short 0x500000",
        "call 0x7f0000000000", "mov rbx, [0x7f0000000000]", "mov eax, [rax+0x100000000]", "vaddps xmm0{k0}, xmm1, xmm2",
        "add eax{k1}, 1", "mov eax, 1/0", "mov eax, (1", "db 256", "mov eax, é", "mov eax, [é+1]", "vmovdqu8 [rax]{k1}{z}, zmm0",
    ] {
        assert!(assemble_line(text, IP).is_err(), "{text} was accepted");
    }
    let deep = format!("mov eax, {}1{}", "(".repeat(200), ")".repeat(200));
    assert!(assemble_line(&deep, IP).is_err());
    assert!(assemble_line(&"a".repeat(5000), IP).is_err());
}

/// Register forms that accept rounding or {sae} also assemble without it.
#[test]
fn avx512_decorators_are_optional() {
    let mut enc = Encoder::new(64);
    let mut fmt = IntelFormatter::new();
    let mut failures = Vec::new();
    let mut seen = HashSet::new();
    for form in &table::table().forms {
        let info = form.proto.code().op_code();
        if !(info.can_use_rounding_control() || info.can_suppress_all_exceptions()) {
            continue;
        }
        let mut p = form.proto;
        p.set_rounding_control(RoundingControl::None);
        p.set_suppress_all_exceptions(false);
        let Ok(bytes) = encode(&mut enc, &p, table::PROBE_IP) else { continue };
        if decode(&bytes, table::PROBE_IP).code() != p.code() || !seen.insert(p.code()) {
            continue;
        }
        if let Err(e) = round_trip(&mut fmt, &bytes, table::PROBE_IP) {
            failures.push(e);
        }
    }
    assert!(failures.is_empty(), "{} failures\n{}", failures.len(), failures[..failures.len().min(40)].join("\n"));
    assert!(seen.len() > 200, "{} encodings", seen.len());
}

/// Every encoding in the table, with varied registers, immediates, addresses,
/// masks, broadcasts, and prefixes.
#[test]
fn whole_instruction_set_round_trips() {
    let t = table::table();
    let mut enc = Encoder::new(64);
    let mut fmt = IntelFormatter::new();
    let mut failures = Vec::new();
    let mut codes = HashSet::new();
    let mut seen = HashSet::new();
    let mut checked = 0usize;
    for (n, form) in t.forms.iter().enumerate() {
        let code = form.proto.code();
        let info = code.op_code();
        codes.insert(code);
        if info.fwait() {
            continue;
        }
        let mut p = form.proto;
        let has_mem = p.op_kinds().any(|k| k == OpKind::Memory);
        if !seen.insert((code, has_mem, p.immediate32(), p.op0_register(), p.op1_register(), p.segment_prefix())) {
            continue;
        }
        let kinds = info.op_kinds();
        let mut variants = vec![p];
        if has_mem && !kinds.iter().any(|k| is_string_kind(*k) || *k == K::mem_offs) {
            p.set_memory_base(Register::R13);
            p.set_memory_displ_size(1);
            p.set_memory_displacement64(if n % 2 == 0 { 0x40 } else { (-0x1230i64) as u64 });
            if n % 3 == 0 {
                p.set_segment_prefix(Register::GS);
            }
            if p.memory_index() == Register::None && n % 4 == 0 {
                p.set_memory_index(Register::R10);
                p.set_memory_index_scale(4);
            }
            variants.push(p);
        }
        if !has_mem && info.can_use_rounding_control() {
            let mut q = form.proto;
            q.set_rounding_control(RoundingControl::RoundUp);
            variants.push(q);
        } else if !has_mem && info.can_suppress_all_exceptions() {
            let mut q = form.proto;
            q.set_suppress_all_exceptions(true);
            variants.push(q);
        }
        let mut q = form.proto;
        if info.can_use_op_mask_register() {
            q.set_op_mask(Register::K3);
            q.set_zeroing_masking(info.can_use_zeroing_masking() && q.op0_kind() == OpKind::Register);
            variants.push(q);
        }
        if info.can_broadcast() && has_mem {
            q.set_is_broadcast(true);
            variants.push(q);
        }
        let mut q = form.proto;
        if kinds.iter().any(|k| is_string_kind(*k)) {
            for (i, k) in kinds.iter().enumerate() {
                if is_string_kind(*k) {
                    set_string(&mut q, i as u32, *k, true);
                }
            }
            q.set_has_rep_prefix(info.can_use_rep_prefix());
            variants.push(q);
        }
        if has_mem && info.can_use_lock_prefix() {
            let mut q = form.proto;
            q.set_has_lock_prefix(true);
            variants.push(q);
        }
        for v in variants {
            let Ok(bytes) = encode(&mut enc, &v, table::PROBE_IP) else { continue };
            if decode(&bytes, table::PROBE_IP).code() != code {
                continue;
            }
            checked += 1;
            if let Err(e) = round_trip(&mut fmt, &bytes, table::PROBE_IP) {
                failures.push(format!("{code:?}: {e}"));
            }
        }
    }
    assert!(failures.is_empty(), "{} failures\n{}", failures.len(), failures[..failures.len().min(40)].join("\n"));
    assert!(codes.len() > 3000 && checked > 10000, "{} codes, {checked} checked", codes.len());
}

fn system_lib(name: &str) -> Option<Vec<u8>> {
    ["/lib/x86_64-linux-gnu", "/usr/lib/x86_64-linux-gnu", "/lib64", "/usr/lib64", "/usr/lib", "/lib"]
        .iter()
        .find_map(|dir| std::fs::read(format!("{dir}/{name}")).ok())
}

/// Round-trips the code in a real binary. Repeated shapes of one encoding are
/// sampled so the suite stays quick in a debug build.
fn sweep(label: &str, data: &[u8], per_shape: usize) -> (usize, usize) {
    let obj = object::File::parse(data).expect(label);
    let mut fmt = IntelFormatter::new();
    let mut shapes: HashMap<(Code, u32), usize> = HashMap::new();
    let mut codes = HashSet::new();
    let mut failures = Vec::new();
    let mut checked = 0;
    for section in obj.sections() {
        if section.kind() != object::SectionKind::Text {
            continue;
        }
        let bytes = section.data().expect(label);
        let base = section.address() + 0x7f12_3400_0000;
        let mut d = Decoder::with_ip(64, bytes, base, DecoderOptions::NONE);
        while d.can_decode() {
            let at = d.position();
            let insn = d.decode();
            if insn.is_invalid() {
                continue;
            }
            let shape = (0..insn.op_count()).fold(insn.memory_displ_size() + 16 * insn.is_ip_rel_memory_operand() as u32, |acc, i| {
                acc.wrapping_mul(31).wrapping_add(insn.op_kind(i) as u32)
            }) ^ ((insn.has_lock_prefix() as u32) << 28)
                ^ ((insn.has_rep_prefix() as u32) << 29)
                ^ ((insn.has_segment_prefix() as u32) << 30)
                ^ ((insn.is_broadcast() as u32) << 31);
            let count = shapes.entry((insn.code(), shape)).or_default();
            *count += 1;
            if *count > per_shape && *count % 97 != 0 {
                continue;
            }
            codes.insert(insn.code());
            checked += 1;
            if let Err(e) = round_trip(&mut fmt, &bytes[at..at + insn.len()], insn.ip()) {
                failures.push(e);
            }
        }
    }
    assert!(failures.is_empty(), "{label}: {} failures\n{}", failures.len(), failures[..failures.len().min(40)].join("\n"));
    (checked, codes.len())
}

#[test]
#[cfg(all(target_os = "linux", target_arch = "x86_64"))]
fn libc_and_libm_round_trip() {
    let libc = system_lib("libc.so.6").expect("libc.so.6");
    let (checked, codes) = sweep("libc", &libc, 40);
    assert!(checked > 5000 && codes > 200, "libc: {checked} instructions, {codes} encodings");
    if let Some(libm) = system_lib("libm.so.6") {
        sweep("libm", &libm, 20);
    }
}

#[test]
fn own_test_binary_round_trips() {
    let data = std::fs::read(std::env::current_exe().unwrap()).unwrap();
    let (checked, _) = sweep("test binary", &data, 10);
    assert!(checked > 1000, "{checked}");
}
