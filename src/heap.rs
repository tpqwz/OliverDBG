//! glibc heap chunk fields used by the `heap` list.
//!
//! A chunk header is two words: the previous size, then the size of this chunk.
//! The low three bits of the size word are flags. The user pointer is 16 bytes
//! past the chunk. These constants are the public glibc layout, not a copy of
//! another debugger.

pub const PREV_INUSE: u64 = 1;
pub const IS_MMAPPED: u64 = 2;
pub const NON_MAIN_ARENA: u64 = 4;
/// One list stops here so a corrupt size cannot walk forever.
pub const MAX_HEAP_CHUNKS: usize = 4096;
/// How far into an anonymous mapping the first arena chunk may sit.
pub const ARENA_SCAN: u64 = 0x1000;

pub fn chunk_bytes(size_word: u64) -> u64 {
    size_word & !7
}

pub fn usable_bytes(size_word: u64) -> u64 {
    chunk_bytes(size_word).saturating_sub(8)
}

pub fn chunk_fits(size_word: u64, chunk: u64, end: u64) -> bool {
    let size = chunk_bytes(size_word);
    size >= 0x20 && size % 16 == 0 && chunk.checked_add(size).is_some_and(|next| next <= end)
}

pub fn flag_set(size_word: u64, flag: u64) -> bool {
    size_word & flag != 0
}

/// `used` when the following chunk still says this one is in use.
/// `free` when that previous-in-use bit is clear. `top` when this chunk runs
/// to the end of the mapping and has no following header.
pub fn chunk_state(next_size: Option<u64>, chunk_end: u64, region_end: u64) -> &'static str {
    match next_size {
        Some(next) if !flag_set(next, PREV_INUSE) => "free",
        Some(_) => "used",
        None if chunk_end >= region_end => "top",
        None => "used",
    }
}

pub fn format_chunk(user: u64, size_word: u64, state: &str, place: &str) -> String {
    if place.is_empty() {
        format!("chunk {user:#x} size {:#x} {state}\n", usable_bytes(size_word))
    } else {
        format!(
            "chunk {user:#x} size {:#x} {state} {place}\n",
            usable_bytes(size_word)
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn size_word_keeps_length_and_flags_apart() {
        let word = 0x3f0 | PREV_INUSE;
        assert_eq!(chunk_bytes(word), 0x3f0);
        assert_eq!(usable_bytes(word), 0x3e8);
        assert!(chunk_fits(word, 0x1000, 0x1000 + 0x3f0));
        assert!(!chunk_fits(word, 0x1000, 0x1000 + 0x3e0));
        assert!(flag_set(0x81000 | IS_MMAPPED, IS_MMAPPED));
        assert!(flag_set(0x7e0 | NON_MAIN_ARENA | PREV_INUSE, NON_MAIN_ARENA));
    }

    #[test]
    fn next_prev_inuse_marks_used_and_free() {
        assert_eq!(chunk_state(Some(0x30 | PREV_INUSE), 0x2000, 0x4000), "used");
        assert_eq!(chunk_state(Some(0x30), 0x2000, 0x4000), "free");
        assert_eq!(chunk_state(None, 0x4000, 0x4000), "top");
    }

    #[test]
    fn chunk_line_keeps_the_user_pointer_and_usable_size() {
        let line = format_chunk(0x10010, 0x3f0 | PREV_INUSE, "used", "");
        assert_eq!(line, "chunk 0x10010 size 0x3e8 used\n");
        let mmap = format_chunk(0x20010, 0x81000 | IS_MMAPPED, "used", "mmap");
        assert!(mmap.contains("mmap"), "{mmap}");
        assert!(mmap.contains("size 0x80ff8"), "{mmap}");
    }
}
