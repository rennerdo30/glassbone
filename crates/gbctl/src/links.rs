//! The links in a Windows image, such as "All Users".
//!
//! `wimapply` makes links of Linux out of them, and `/ProgramData` leads out of drive C:. The kernel keeps the links of Windows as an
//! empty file or folder with the data that Windows has for them (`nt_links.c`).

use std::fs::{self, File, FileTimes};
use std::io;
use std::path::Path;

/// IO_REPARSE_TAG_MOUNT_POINT: always to a folder, by its whole name
pub const JUNCTION: u32 = 0xA000_0003;
/// IO_REPARSE_TAG_SYMLINK
pub const SYMBOLIC: u32 = 0xA000_000C;
/// SYMLINK_FLAG_RELATIVE
const RELATIVE: u32 = 1;

fn utf16(text: &str) -> Vec<u8> {
    text.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

/// REPARSE_DATA_BUFFER for a link that Linux has with `target`; nothing for a name that Windows cannot have
fn data(tag: u32, target: &Path) -> Option<Vec<u8>> {
    let target = target.to_str()?.replace('/', "\\");
    let is_relative = !target.starts_with('\\');
    let shown = if is_relative {
        target
    } else {
        format!("C:{target}")
    };
    let full = if is_relative {
        shown.clone()
    } else {
        format!("\\??\\{shown}")
    };
    let (full, shown) = (utf16(&full), utf16(&shown));
    let end = [0u8; 2];
    let mut body = Vec::new();
    let shown_at = full.len() + end.len();
    for number in [0, full.len(), shown_at, shown.len()] {
        body.extend(u16::try_from(number).ok()?.to_le_bytes());
    }
    if tag == SYMBOLIC {
        body.extend(if is_relative { RELATIVE } else { 0 }.to_le_bytes());
    }
    for part in [&full[..], &end, &shown, &end] {
        body.extend(part);
    }
    let mut all = tag.to_le_bytes().to_vec();
    all.extend(u16::try_from(body.len()).ok()?.to_le_bytes());
    all.extend(end);
    all.extend(body);
    Some(all)
}

/// Puts an empty file or folder in the place of the Linux link at `path`; what has to be stored with it
pub fn replace(path: &Path, tag: u32, is_folder: bool) -> io::Result<Option<Vec<u8>>> {
    let Some(data) = data(tag, &fs::read_link(path)?) else {
        return Ok(None);
    };
    let written = fs::symlink_metadata(path)?.modified()?;
    fs::remove_file(path)?;
    if is_folder {
        fs::create_dir(path)?;
        File::open(path)?
    } else {
        File::create(path)?
    }
    .set_times(FileTimes::new().set_modified(written))?;
    Ok(Some(data))
}

pub fn is_link(tag: u32) -> bool {
    tag == JUNCTION || tag == SYMBOLIC
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(tag: u32, text: &str) -> Vec<u8> {
        data(tag, Path::new(text)).unwrap()
    }

    #[test]
    fn a_junction_has_the_whole_name() {
        let found = target(JUNCTION, "/Users/Default");
        let full = utf16("\\??\\C:\\Users\\Default");
        let shown = utf16("C:\\Users\\Default");
        assert_eq!(found[..4], [3, 0, 0, 0xa0]);
        assert_eq!(
            found[4],
            u8::try_from(8 + full.len() + shown.len() + 4).unwrap()
        );
        assert_eq!(found[8..16], [0, 0, 40, 0, 42, 0, 32, 0]);
        assert_eq!(found[16..56], full);
        assert_eq!(found[58..90], shown);
        assert_eq!(found.len(), 92);
    }

    #[test]
    fn a_symbolic_link_says_whether_it_is_relative() {
        assert_eq!(target(SYMBOLIC, "/ProgramData")[16..20], [0, 0, 0, 0]);
        let found = target(SYMBOLIC, "../other");
        assert_eq!(found[16..20], [1, 0, 0, 0]);
        assert_eq!(found[20..36], utf16("..\\other"));
    }
}
