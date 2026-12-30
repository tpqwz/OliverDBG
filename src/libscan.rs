//! Match functions from relocatable object files and archives against live code.
//!
//! Patterns come from the object bytes. Relocation sites are wildcards, because
//! the linker fills those fields. Nothing here is copied from another debugger.

use crate::error::{err, Result};
use crate::pattern::Pattern;
use crate::symbols::demangle_name;
use object::{Object, ObjectSection, ObjectSymbol, SymbolKind, SymbolSection};
use std::collections::{HashMap, HashSet};
use std::path::{Path, PathBuf};

/// Hits one scan keeps.
pub const MAX_HITS: usize = 256;
/// Functions kept from the named objects.
const MAX_IMAGES: usize = 4096;
/// Archive members read from one archive.
const MAX_MEMBERS: usize = 2048;
/// Bytes of one object or archive.
const MAX_FILE: u64 = 64 * 1024 * 1024;
/// Shortest function body kept. A shorter run matches too many places.
const MIN_LEN: usize = 8;
/// Fixed bytes a kept body must still have after relocations are masked.
const MIN_FIXED: usize = 8;
/// Longest function body kept.
const MAX_LEN: usize = 4096;

/// One function image taken from an object file.
#[derive(Clone, Debug)]
pub struct Image {
    pub name: String,
    pub pattern: Pattern,
}

/// Load function images from object files, archives, or a directory of those.
pub fn load_images(paths: &[String]) -> Result<Vec<Image>> {
    if paths.is_empty() {
        return Err(err("libscan <path>"));
    }
    let mut images = Vec::new();
    for path in paths {
        load_path(Path::new(path), &mut images)?;
        if images.len() >= MAX_IMAGES {
            images.truncate(MAX_IMAGES);
            break;
        }
    }
    drop_ambiguous(&mut images);
    if images.is_empty() {
        return Err(err("no object file"));
    }
    Ok(images)
}

fn load_path(path: &Path, images: &mut Vec<Image>) -> Result<()> {
    let meta = std::fs::metadata(path).map_err(|_| err(format!("cannot read {}", path.display())))?;
    if meta.is_dir() {
        let mut kids: Vec<PathBuf> = std::fs::read_dir(path)
            .map_err(|_| err(format!("cannot read {}", path.display())))?
            .filter_map(|entry| entry.ok().map(|entry| entry.path()))
            .filter(|child| child.is_file() && is_object_name(child))
            .collect();
        kids.sort();
        if kids.is_empty() {
            return Err(err("no object file"));
        }
        for kid in kids {
            load_file(&kid, images)?;
            if images.len() >= MAX_IMAGES {
                break;
            }
        }
        return Ok(());
    }
    load_file(path, images)
}

fn is_object_name(path: &Path) -> bool {
    path.extension()
        .and_then(|ext| ext.to_str())
        .is_some_and(|ext| ext.eq_ignore_ascii_case("o") || ext.eq_ignore_ascii_case("a"))
}

fn load_file(path: &Path, images: &mut Vec<Image>) -> Result<()> {
    let meta = std::fs::metadata(path).map_err(|_| err(format!("cannot read {}", path.display())))?;
    if meta.len() > MAX_FILE {
        return Err(err(format!("{} is too large", path.display())));
    }
    let data = std::fs::read(path).map_err(|_| err(format!("cannot read {}", path.display())))?;
    if data.starts_with(b"!<arch>\n") {
        return load_archive(&data, images);
    }
    load_object(&data, images)
}

fn load_archive(data: &[u8], images: &mut Vec<Image>) -> Result<()> {
    let archive = object::read::archive::ArchiveFile::parse(data).map_err(|_| err("not an object file"))?;
    let mut members = 0usize;
    for member in archive.members() {
        let member = member.map_err(|_| err("not an object file"))?;
        members += 1;
        if members > MAX_MEMBERS || images.len() >= MAX_IMAGES {
            break;
        }
        let bytes = member.data(data).map_err(|_| err("not an object file"))?;
        if bytes.is_empty() {
            continue;
        }
        // An import stub or a non-ELF member is not a function image.
        let _ = load_object(bytes, images);
    }
    Ok(())
}

fn load_object(data: &[u8], images: &mut Vec<Image>) -> Result<()> {
    let obj = object::File::parse(data).map_err(|_| err("not an object file"))?;
    if obj.architecture() != object::Architecture::X86_64 {
        return Err(err("not an object file"));
    }
    if obj.kind() != object::ObjectKind::Relocatable {
        return Err(err("not an object file"));
    }
    let mut funcs: Vec<(u64, u64, object::SectionIndex, String)> = Vec::new();
    for sym in obj.symbols() {
        if sym.kind() != SymbolKind::Text || sym.is_undefined() {
            continue;
        }
        let Ok(name) = sym.name() else { continue };
        if name.is_empty() || name.starts_with('.') {
            continue;
        }
        let SymbolSection::Section(index) = sym.section() else {
            continue;
        };
        funcs.push((sym.address(), sym.size(), index, demangle_name(name)));
    }
    funcs.sort_by_key(|row| (row.2 .0, row.0));
    for (i, (addr, size, index, name)) in funcs.iter().enumerate() {
        if images.len() >= MAX_IMAGES {
            break;
        }
        let Ok(section) = obj.section_by_index(*index) else {
            continue;
        };
        if section.kind() != object::SectionKind::Text {
            continue;
        }
        let Ok(bytes) = section.data() else {
            continue;
        };
        let start = addr.saturating_sub(section.address()) as usize;
        if start >= bytes.len() {
            continue;
        }
        let mut len = *size as usize;
        if len == 0 {
            let next = funcs[i + 1..]
                .iter()
                .find(|row| row.2 == *index && row.0 > *addr)
                .map(|row| row.0.saturating_sub(section.address()) as usize)
                .unwrap_or(bytes.len());
            len = next.saturating_sub(start);
        }
        if len < MIN_LEN || start + len > bytes.len() {
            continue;
        }
        len = len.min(MAX_LEN);
        let mut mask: Vec<Option<u8>> = bytes[start..start + len].iter().copied().map(Some).collect();
        if !mask_relocs(&section, start, &mut mask) {
            continue;
        }
        let fixed = mask.iter().filter(|byte| byte.is_some()).count();
        if fixed < MIN_FIXED {
            continue;
        }
        images.push(Image {
            name: name.clone(),
            pattern: Pattern { bytes: mask },
        });
    }
    Ok(())
}

/// Turn each relocation field inside the function into wildcards.
/// Returns false when a relocation width is unknown.
fn mask_relocs(section: &object::Section<'_, '_>, start: usize, mask: &mut [Option<u8>]) -> bool {
    let end = start + mask.len();
    for (offset, reloc) in section.relocations() {
        let at = offset as usize;
        let width = reloc_width(&reloc);
        if width == 0 {
            if at >= start && at < end {
                return false;
            }
            continue;
        }
        let reloc_end = at.saturating_add(width);
        if reloc_end <= start || at >= end {
            continue;
        }
        let from = at.max(start);
        let to = reloc_end.min(end);
        for i in from..to {
            mask[i - start] = None;
        }
    }
    true
}

fn reloc_width(reloc: &object::Relocation) -> usize {
    let bits = reloc.size() as usize;
    if bits == 0 || bits % 8 != 0 {
        0
    } else {
        bits / 8
    }
}

/// Drop a body that more than one name shares. The match would not pick a name.
fn drop_ambiguous(images: &mut Vec<Image>) {
    let mut names: HashMap<Vec<Option<u8>>, HashSet<String>> = HashMap::new();
    for image in images.iter() {
        names
            .entry(image.pattern.bytes.clone())
            .or_default()
            .insert(image.name.clone());
    }
    images.retain(|image| names.get(&image.pattern.bytes).is_some_and(|set| set.len() == 1));
    let mut seen = HashSet::new();
    images.retain(|image| seen.insert((image.name.clone(), image.pattern.bytes.clone())));
}

/// True when `buf[at..]` matches `pattern` and that offset is a function start.
pub fn hit_at(buf: &[u8], at: usize, pattern: &Pattern) -> bool {
    pattern.hits_at(buf, at) && function_start(buf, at)
}

fn function_start(buf: &[u8], at: usize) -> bool {
    if at == 0 {
        return true;
    }
    let prev = buf[at - 1];
    if matches!(prev, 0x00 | 0x90 | 0xcc | 0xc3 | 0xcb) {
        return true;
    }
    if at >= 2 && buf[at - 2] == 0x0f && prev == 0x0b {
        return true;
    }
    if at >= 4 && buf[at - 4] == 0x0f && buf[at - 3] == 0x1f {
        return true;
    }
    if at >= 3 && buf[at - 3] == 0x0f && buf[at - 2] == 0x1f {
        return true;
    }
    false
}

/// Offsets in `buf` where `pattern` matches a function start. At most two, so a
/// second hit can mark the body as ambiguous in this mapping.
pub fn find_hits(buf: &[u8], pattern: &Pattern) -> Vec<usize> {
    let n = pattern.bytes.len();
    if n == 0 || buf.len() < n {
        return Vec::new();
    }
    let mut hits = Vec::new();
    let mut i = 0usize;
    while i + n <= buf.len() {
        if hit_at(buf, i, pattern) {
            hits.push(i);
            if hits.len() >= 2 {
                break;
            }
            i += 1;
        } else {
            i += 1;
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;

    fn workdir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("oliverdbg-libscan-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        dir
    }

    fn compile_obj(dir: &Path, src_name: &str, src: &str) -> PathBuf {
        let src_path = dir.join(src_name);
        std::fs::write(&src_path, src).expect("src");
        let obj = dir.join(src_name.replace(".c", ".o"));
        let status = Command::new("gcc")
            .args(["-O0", "-fno-inline", "-fno-omit-frame-pointer", "-c"])
            .arg(&src_path)
            .arg("-o")
            .arg(&obj)
            .status()
            .expect("gcc");
        assert!(status.success(), "gcc -c {}", src_path.display());
        obj
    }

    const MARK: &str = r#"
volatile int libscan_box;
__attribute__((noinline)) int libscan_mark(int x) {
    libscan_box += x + 0x13579bdf;
    return libscan_box;
}
__attribute__((noinline)) int libscan_peer(int x) {
    return libscan_mark(x) + 3;
}
"#;

    #[test]
    fn object_keeps_mark_and_masks_the_relocation() {
        let dir = workdir("obj");
        let obj = compile_obj(&dir, "mark.c", MARK);
        let images = load_images(&[obj.to_string_lossy().into_owned()]).expect("images");
        let mark = images.iter().find(|image| image.name == "libscan_mark").expect("mark");
        assert!(mark.pattern.bytes.len() >= MIN_LEN);
        assert!(mark.pattern.bytes.iter().any(|byte| byte.is_none()), "relocation stayed fixed");
        assert!(images.iter().any(|image| image.name == "libscan_peer"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn archive_and_directory_yield_the_same_names() {
        let dir = workdir("ar");
        let obj = compile_obj(&dir, "mark.c", MARK);
        let archive = dir.join("mark.a");
        let status = Command::new("ar").args(["rcs"]).arg(&archive).arg(&obj).status().expect("ar");
        assert!(status.success());
        let from_ar = load_images(&[archive.to_string_lossy().into_owned()]).expect("archive");
        let from_dir = load_images(&[dir.to_string_lossy().into_owned()]).expect("dir");
        assert!(from_ar.iter().any(|image| image.name == "libscan_mark"));
        assert!(from_dir.iter().any(|image| image.name == "libscan_peer"));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn linked_elf_is_not_an_object_file() {
        let dir = workdir("elf");
        let obj = compile_obj(&dir, "mark.c", MARK);
        let bin = dir.join("mark");
        std::fs::write(dir.join("main.c"), "int libscan_mark(int); int main(void){return libscan_mark(1);}").unwrap();
        let status = Command::new("gcc")
            .args(["-O0", "-fno-inline"])
            .arg(dir.join("main.c"))
            .arg(&obj)
            .arg("-o")
            .arg(&bin)
            .status()
            .expect("gcc");
        assert!(status.success());
        let err = load_images(&[bin.to_string_lossy().into_owned()]).unwrap_err();
        assert!(err.to_string().contains("not an object file"), "{err}");
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn identical_bodies_with_two_names_are_dropped() {
        let mut images = vec![
            Image {
                name: "one".into(),
                pattern: Pattern {
                    bytes: vec![Some(0x90); 8],
                },
            },
            Image {
                name: "two".into(),
                pattern: Pattern {
                    bytes: vec![Some(0x90); 8],
                },
            },
            Image {
                name: "keep".into(),
                pattern: Pattern {
                    bytes: vec![Some(0xcc); 8],
                },
            },
        ];
        drop_ambiguous(&mut images);
        assert_eq!(images.len(), 1);
        assert_eq!(images[0].name, "keep");
    }

    #[test]
    fn a_match_in_the_middle_of_other_bytes_is_not_a_function() {
        let pattern = Pattern {
            bytes: vec![Some(0xf3), Some(0x0f), Some(0x1e), Some(0xfa), Some(0xc3), Some(0x90), Some(0x90), Some(0x90)],
        };
        let mut mid = vec![0x51, 0x52];
        mid.extend(pattern.bytes.iter().map(|byte| byte.unwrap()));
        assert!(find_hits(&mid, &pattern).is_empty());
        let mut padded = vec![0xc3];
        padded.extend(pattern.bytes.iter().map(|byte| byte.unwrap()));
        assert_eq!(find_hits(&padded, &pattern), vec![1]);
    }
}
