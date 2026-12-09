use crate::error::{err, Result, MAX_HITS};
use crate::pattern::Pattern;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ValueType {
    U8,
    U16,
    U32,
    U64,
    I8,
    I16,
    I32,
    I64,
    F32,
    F64,
    Str,
    Str16,
    Aob,
}

impl ValueType {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "u8" | "byte" => Self::U8,
            "u16" | "word" => Self::U16,
            "u32" | "dword" => Self::U32,
            "u64" | "qword" => Self::U64,
            "i8" => Self::I8,
            "i16" => Self::I16,
            "i32" => Self::I32,
            "i64" => Self::I64,
            "f32" | "float" => Self::F32,
            "f64" | "double" => Self::F64,
            "str" | "string" => Self::Str,
            "str16" | "utf16" => Self::Str16,
            "aob" | "bytes" => Self::Aob,
            other => return Err(err(format!("unknown scan type {other}"))),
        })
    }

    pub fn width(self) -> Option<usize> {
        Some(match self {
            Self::U8 | Self::I8 => 1,
            Self::U16 | Self::I16 => 2,
            Self::U32 | Self::I32 | Self::F32 => 4,
            Self::U64 | Self::I64 | Self::F64 => 8,
            Self::Str | Self::Str16 | Self::Aob => return None,
        })
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::U8 => "u8",
            Self::U16 => "u16",
            Self::U32 => "u32",
            Self::U64 => "u64",
            Self::I8 => "i8",
            Self::I16 => "i16",
            Self::I32 => "i32",
            Self::I64 => "i64",
            Self::F32 => "f32",
            Self::F64 => "f64",
            Self::Str => "str",
            Self::Str16 => "str16",
            Self::Aob => "aob",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ScanMode {
    Eq,
    Gt,
    Lt,
    Between,
    Unknown,
    Changed,
    Unchanged,
    Inc,
    Dec,
    IncBy,
    DecBy,
}

impl ScanMode {
    pub fn parse(s: &str) -> Result<Self> {
        Ok(match s.to_ascii_lowercase().as_str() {
            "eq" | "=" | "exact" => Self::Eq,
            "gt" | ">" | "bigger" => Self::Gt,
            "lt" | "<" | "smaller" => Self::Lt,
            "between" => Self::Between,
            "unknown" => Self::Unknown,
            "changed" => Self::Changed,
            "unchanged" => Self::Unchanged,
            "inc" | "increased" => Self::Inc,
            "dec" | "decreased" => Self::Dec,
            "incby" => Self::IncBy,
            "decby" => Self::DecBy,
            other => return Err(err(format!("unknown scan mode {other}"))),
        })
    }

    pub fn needs_previous(self) -> bool {
        matches!(
            self,
            Self::Changed | Self::Unchanged | Self::Inc | Self::Dec | Self::IncBy | Self::DecBy
        )
    }
}

#[derive(Clone, Debug)]
pub struct Hit {
    pub addr: u64,
    pub bytes: Vec<u8>,
}

pub fn encode_number(ty: ValueType, text: &str) -> Result<Vec<u8>> {
    let text = text.trim();
    match ty {
        ValueType::F32 => {
            let v: f32 = text
                .parse()
                .map_err(|_| err(format!("bad f32 {text}")))?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::F64 => {
            let v: f64 = text
                .parse()
                .map_err(|_| err(format!("bad f64 {text}")))?;
            Ok(v.to_le_bytes().to_vec())
        }
        ValueType::Str => Ok(text.as_bytes().to_vec()),
        ValueType::Str16 => {
            let mut out = Vec::new();
            for u in text.encode_utf16() {
                out.extend_from_slice(&u.to_le_bytes());
            }
            Ok(out)
        }
        ValueType::Aob => {
            let p = Pattern::parse(text)?;
            if p.bytes.iter().any(|b| b.is_none()) {
                return Err(err("scan value cannot contain wildcards; the pattern is the value"));
            }
            Ok(p.bytes.into_iter().map(|b| b.unwrap()).collect())
        }
        _ => {
            let (neg, digits) = if let Some(rest) = text.strip_prefix('-') {
                (true, rest)
            } else {
                (false, text)
            };
            let v = if let Some(hex) = digits.strip_prefix("0x").or_else(|| digits.strip_prefix("0X"))
            {
                i128::from_str_radix(hex, 16).map_err(|_| err("bad hex"))?
            } else {
                digits.parse::<i128>().map_err(|_| err(format!("bad number {text}")))?
            };
            let v = if neg { -v } else { v };
            let width = ty.width().unwrap();
            let bytes = v.to_le_bytes();
            Ok(bytes[..width].to_vec())
        }
    }
}

pub fn format_value(ty: ValueType, bytes: &[u8]) -> String {
    match ty {
        ValueType::U8 => bytes.first().map(|b| b.to_string()).unwrap_or_default(),
        ValueType::U16 => read_int::<u16>(bytes).to_string(),
        ValueType::U32 => read_int::<u32>(bytes).to_string(),
        ValueType::U64 => read_int::<u64>(bytes).to_string(),
        ValueType::I8 => (read_int::<u8>(bytes) as i8).to_string(),
        ValueType::I16 => (read_int::<u16>(bytes) as i16).to_string(),
        ValueType::I32 => (read_int::<u32>(bytes) as i32).to_string(),
        ValueType::I64 => (read_int::<u64>(bytes) as i64).to_string(),
        ValueType::F32 => f32::from_le_bytes(pad4(bytes)).to_string(),
        ValueType::F64 => f64::from_le_bytes(pad8(bytes)).to_string(),
        ValueType::Str | ValueType::Aob => bytes
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect::<Vec<_>>()
            .join(" "),
        ValueType::Str16 => bytes
            .chunks(2)
            .map(|c| u16::from_le_bytes([c.first().copied().unwrap_or(0), c.get(1).copied().unwrap_or(0)]))
            .take_while(|u| *u != 0)
            .map(|u| char::from_u32(u as u32).unwrap_or('?'))
            .collect(),
    }
}

fn pad4(bytes: &[u8]) -> [u8; 4] {
    let mut a = [0u8; 4];
    let n = bytes.len().min(4);
    a[..n].copy_from_slice(&bytes[..n]);
    a
}
fn pad8(bytes: &[u8]) -> [u8; 8] {
    let mut a = [0u8; 8];
    let n = bytes.len().min(8);
    a[..n].copy_from_slice(&bytes[..n]);
    a
}

fn read_int<T: Copy + Default + FromLe>(bytes: &[u8]) -> T
where
    T: Sized,
{
    T::from_le(bytes)
}

trait FromLe: Sized {
    fn from_le(bytes: &[u8]) -> Self;
}
macro_rules! from_le_impl {
    ($t:ty) => {
        impl FromLe for $t {
            fn from_le(bytes: &[u8]) -> Self {
                let mut a = [0u8; std::mem::size_of::<$t>()];
                let n = bytes.len().min(a.len());
                a[..n].copy_from_slice(&bytes[..n]);
                <$t>::from_le_bytes(a)
            }
        }
    };
}
from_le_impl!(u8);
from_le_impl!(u16);
from_le_impl!(u32);
from_le_impl!(u64);

fn as_i128(ty: ValueType, bytes: &[u8]) -> i128 {
    match ty {
        ValueType::U8 => read_int::<u8>(bytes) as i128,
        ValueType::U16 => read_int::<u16>(bytes) as i128,
        ValueType::U32 => read_int::<u32>(bytes) as i128,
        ValueType::U64 => read_int::<u64>(bytes) as i128,
        ValueType::I8 => read_int::<u8>(bytes) as i8 as i128,
        ValueType::I16 => read_int::<u16>(bytes) as i16 as i128,
        ValueType::I32 => read_int::<u32>(bytes) as i32 as i128,
        ValueType::I64 => read_int::<u64>(bytes) as i64 as i128,
        _ => 0,
    }
}

fn as_f64(ty: ValueType, bytes: &[u8]) -> f64 {
    match ty {
        ValueType::F32 => f32::from_le_bytes(pad4(bytes)) as f64,
        ValueType::F64 => f64::from_le_bytes(pad8(bytes)),
        _ => as_i128(ty, bytes) as f64,
    }
}

pub fn accept(
    mode: ScanMode,
    ty: ValueType,
    previous: Option<&[u8]>,
    current: &[u8],
    sample: Option<&[u8]>,
    sample_hi: Option<&[u8]>,
) -> bool {
    if mode == ScanMode::Unknown {
        return true;
    }
    if ty == ValueType::Aob || ty == ValueType::Str || ty == ValueType::Str16 {
        return match mode {
            ScanMode::Eq => sample.is_some_and(|s| s == current),
            ScanMode::Changed => previous.is_some_and(|p| p != current),
            ScanMode::Unchanged => previous.is_some_and(|p| p == current),
            _ => false,
        };
    }
    let numeric = !matches!(ty, ValueType::F32 | ValueType::F64);
    let cur = as_f64(ty, current);
    let prev = previous.map(|p| as_f64(ty, p));
    let want = sample.map(|s| as_f64(ty, s));
    let hi = sample_hi.map(|s| as_f64(ty, s));
    match mode {
        ScanMode::Eq => {
            if numeric {
                sample.is_some_and(|s| s == &current[..s.len().min(current.len())] && s.len() == current.len())
            } else {
                want.is_some_and(|w| w.to_bits() == cur.to_bits())
            }
        }
        ScanMode::Gt => want.is_some_and(|w| cur > w),
        ScanMode::Lt => want.is_some_and(|w| cur < w),
        ScanMode::Between => want.is_some_and(|w| hi.is_some_and(|h| cur >= w && cur <= h)),
        ScanMode::Unknown => true,
        ScanMode::Changed => prev.is_some_and(|p| p.to_bits() != cur.to_bits()),
        ScanMode::Unchanged => prev.is_some_and(|p| p.to_bits() == cur.to_bits()),
        ScanMode::Inc => prev.is_some_and(|p| cur > p),
        ScanMode::Dec => prev.is_some_and(|p| cur < p),
        ScanMode::IncBy => prev.zip(want).is_some_and(|(p, d)| (cur - p - d).abs() < f64::EPSILON * 8.0),
        ScanMode::DecBy => prev.zip(want).is_some_and(|(p, d)| (p - cur - d).abs() < f64::EPSILON * 8.0),
    }
}

/// Scan one readable window. `align` is the step. Returns false when the hit cap is reached.
pub fn scan_window(
    buf: &[u8],
    base: u64,
    width: usize,
    align: usize,
    mut keep: impl FnMut(usize, &[u8]) -> bool,
    out: &mut Vec<Hit>,
) -> Result<bool> {
    if width == 0 || align == 0 || buf.len() < width {
        return Ok(true);
    }
    let mut i = 0;
    while i + width <= buf.len() {
        let slice = &buf[i..i + width];
        if keep(i, slice) {
            if out.len() >= MAX_HITS {
                return Err(err(format!(
                    "more than {MAX_HITS} hits; narrow the scan"
                )));
            }
            out.push(Hit {
                addr: base + i as u64,
                bytes: slice.to_vec(),
            });
        }
        i += align;
    }
    Ok(true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_u32_little_endian() {
        let sample = encode_number(ValueType::U32, "0x11223344").unwrap();
        assert_eq!(sample, vec![0x44, 0x33, 0x22, 0x11]);
        let buf = [0x44, 0x33, 0x22, 0x11, 0xff, 0, 0, 0];
        let mut hits = Vec::new();
        scan_window(&buf, 0x1000, 4, 4, |_i, s| s == sample.as_slice(), &mut hits).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].addr, 0x1000);
    }

    #[test]
    fn increased_by() {
        let prev = encode_number(ValueType::U32, "10").unwrap();
        let curr = encode_number(ValueType::U32, "12").unwrap();
        let delta = encode_number(ValueType::U32, "2").unwrap();
        assert!(accept(
            ScanMode::IncBy,
            ValueType::U32,
            Some(&prev),
            &curr,
            Some(&delta),
            None
        ));
    }
}
