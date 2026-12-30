use std::fmt;

#[derive(Debug)]
pub struct Error(pub String);

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.0)
    }
}

impl std::error::Error for Error {}

pub type Result<T> = std::result::Result<T, Error>;

pub fn err(message: impl Into<String>) -> Error {
    Error(message.into())
}

pub const MAX_READ: usize = 8 * 1024 * 1024;
pub const MAX_DISASM: usize = 4096;
pub const MAX_HITS: usize = 500_000;
/// Bytes of one mapping `analyze` will walk. A normal module fits; a larger mapping stops here.
pub const MAX_ANALYZE_MAP: usize = 32 * 1024 * 1024;
/// Instructions `analyze` will decode across executable mappings.
pub const MAX_ANALYZE_INSNS: usize = 4_000_000;
/// Hits one code search returns. The walk itself is separately bounded.
pub const MAX_SEARCH_HITS: usize = 4096;
/// Instructions one code search will decode.
pub const MAX_SEARCH_INSNS: usize = 8_000_000;
/// Bytes one code search will read. A normal mapping is searched in full.
pub const MAX_SEARCH_BYTES: usize = 64 * 1024 * 1024;
pub const MAX_EXPR_DEPTH: usize = 64;
pub const MAX_EXPR_LEN: usize = 1024;
pub const MAX_LOG: usize = 2_000;
pub const MAX_TRACE: usize = 10_000;
pub const MAX_SESSION_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_CSTR: usize = 4_096;
