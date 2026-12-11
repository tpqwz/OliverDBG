/// Earlier and later addresses in one listing. At most 64 steps back.
#[derive(Clone, Debug, Default)]
pub struct Trail {
    back: Vec<String>,
    forward: Vec<String>,
}

impl Trail {
    pub fn go(&mut self, current: &str, next: &str) {
        if current.is_empty() || current == next {
            return;
        }
        self.back.push(current.to_string());
        if self.back.len() > 64 {
            self.back.remove(0);
        }
        self.forward.clear();
    }

    pub fn back(&mut self, current: &str) -> Option<String> {
        let prev = self.back.pop()?;
        if !current.is_empty() {
            self.forward.push(current.to_string());
        }
        Some(prev)
    }

    pub fn forward(&mut self, current: &str) -> Option<String> {
        let next = self.forward.pop()?;
        if !current.is_empty() {
            self.back.push(current.to_string());
        }
        Some(next)
    }
}

#[cfg(test)]
mod tests {
    use super::Trail;

    #[test]
    fn back_then_forward_restores_the_address() {
        let mut trail = Trail::default();
        trail.go("1000", "2000");
        trail.go("2000", "3000");
        assert_eq!(trail.back("3000").as_deref(), Some("2000"));
        assert_eq!(trail.back("2000").as_deref(), Some("1000"));
        assert!(trail.back("1000").is_none());
        assert_eq!(trail.forward("1000").as_deref(), Some("2000"));
        assert_eq!(trail.forward("2000").as_deref(), Some("3000"));
    }

    #[test]
    fn a_new_jump_drops_the_forward_list() {
        let mut trail = Trail::default();
        trail.go("1000", "2000");
        trail.go("2000", "3000");
        trail.back("3000");
        trail.go("2000", "4000");
        assert!(trail.forward("4000").is_none());
        assert_eq!(trail.back("4000").as_deref(), Some("2000"));
    }
}
