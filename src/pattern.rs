use crate::error::{err, Result};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Pattern {
    pub bytes: Vec<Option<u8>>,
}

impl Pattern {
    pub fn parse(text: &str) -> Result<Self> {
        let mut bytes = Vec::new();
        for tok in text.split_whitespace() {
            if tok == "?" || tok == "??" || tok == "*" {
                bytes.push(None);
                continue;
            }
            if tok.len() != 2 || !tok.chars().all(|c| c.is_ascii_hexdigit()) {
                return Err(err(format!("bad pattern byte {tok}")));
            }
            bytes.push(Some(u8::from_str_radix(tok, 16).unwrap()));
        }
        if bytes.is_empty() {
            return Err(err("empty pattern"));
        }
        Ok(Pattern { bytes })
    }

    pub fn find(&self, hay: &[u8]) -> Option<usize> {
        let n = self.bytes.len();
        if hay.len() < n {
            return None;
        }
        for i in 0..=hay.len() - n {
            if self.hits_at(hay, i) {
                return Some(i);
            }
        }
        None
    }

    pub fn hits_at(&self, hay: &[u8], i: usize) -> bool {
        if i + self.bytes.len() > hay.len() {
            return false;
        }
        self.bytes.iter().zip(&hay[i..]).all(|(p, b)| match p {
            None => true,
            Some(x) => x == b,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wildcard() {
        let p = Pattern::parse("48 8B ?? C3").unwrap();
        assert_eq!(p.find(&[0x48, 0x8b, 0xff, 0xc3, 0x90]), Some(0));
        assert_eq!(p.find(&[0x90, 0x48, 0x8b, 0x01, 0xc3]), Some(1));
        assert!(p.find(&[0x48, 0x8b, 0xff]).is_none());
    }

    #[test]
    fn question_mark_matches_any_byte() {
        let p = Pattern::parse("de ad ? f1").unwrap();
        assert_eq!(p.bytes, vec![Some(0xde), Some(0xad), None, Some(0xf1)]);
        assert!(p.hits_at(&[0xde, 0xad, 0x00, 0xf1], 0));
        assert!(p.hits_at(&[0xde, 0xad, 0xff, 0xf1], 0));
        assert!(!p.hits_at(&[0xde, 0xad, 0x00, 0xf2], 0));
    }
}
