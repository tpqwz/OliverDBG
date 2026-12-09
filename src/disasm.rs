use iced_x86::{Decoder, DecoderOptions, FlowControl, Formatter, Instruction, IntelFormatter};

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
}
