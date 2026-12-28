//! What Windows Setup does to the registry of a freshly applied image.
//!
//! The registry in `install.wim` was made in a system that ran from drive X:. Setup rewrites its
//! paths to the drive Windows is installed on, in every string and in the names of values. Services
//! that compare a path with the real one end themselves otherwise.
//!
//! Both letters take the same room, so the hive files keep their structure.

use std::fs::{self, File};
use std::io::Write;
use std::ops::Range;
use std::path::{Path, PathBuf};

const IMAGE_DRIVE: u8 = b'X';
const SYSTEM_DRIVE: u8 = b'C';
/// The hives whose paths Setup rewrites, from the folder of Windows; the others of an image have none
const HIVES: [&str; 3] = [
    "System32/config/SOFTWARE",
    "System32/config/SYSTEM",
    "System32/config/DEFAULT",
];
/// Every new user gets a copy of this one. The desktop's picture is in it.
const NEW_USERS_HIVE: &str = "Users/Default/NTUSER.DAT";

/* The regf format: a base block, then cells. Offsets inside count from the end of the base block. */
const BASE_BLOCK: usize = 0x1000;
const ROOT_CELL: usize = 0x24;
const CELL_HEADER: usize = 4;
const NIL: u32 = u32::MAX;
const NK_SUBKEYS: usize = 20;
const NK_SUBKEY_LIST: usize = 28;
const NK_VALUES: usize = 36;
const NK_VALUE_LIST: usize = 40;
const VK_NAME_LEN: usize = 2;
const VK_DATA_LEN: usize = 4;
const VK_DATA: usize = 8;
const VK_TYPE: usize = 12;
const VK_FLAGS: usize = 16;
const VK_NAME: usize = 20;
const VK_FLAG_LATIN1: u16 = 1;
const DATA_IN_PLACE: u32 = 0x8000_0000;
/// Longer data is cut into segments of this size.
const BIG_DATA: usize = 16344;
const REG_SZ: u32 = 1;
const REG_EXPAND_SZ: u32 = 2;
const REG_MULTI_SZ: u32 = 7;
/// A damaged hive must not lead in circles.
const DEEPEST: usize = 512;

struct Hive {
    bytes: Vec<u8>,
}

impl Hive {
    fn new(bytes: Vec<u8>) -> Result<Self, String> {
        if bytes.get(..4) != Some(b"regf") {
            return Err("not a registry hive".into());
        }
        Ok(Self { bytes })
    }

    fn u16(&self, at: usize) -> Result<u16, String> {
        self.bytes
            .get(at..at + 2)
            .map(|b| u16::from_le_bytes([b[0], b[1]]))
            .ok_or_else(|| format!("cut off at {at:#x}"))
    }

    fn u32(&self, at: usize) -> Result<u32, String> {
        self.bytes
            .get(at..at + 4)
            .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
            .ok_or_else(|| format!("cut off at {at:#x}"))
    }

    fn cell(offset: u32) -> usize {
        BASE_BLOCK + offset as usize + CELL_HEADER
    }

    fn signature(&self, at: usize) -> &[u8] {
        self.bytes.get(at..at + 2).unwrap_or(&[])
    }

    /// The keys below the key at `nk`, from its list or list of lists
    fn subkeys(&self, nk: usize) -> Result<Vec<usize>, String> {
        let mut found = Vec::new();
        if self.u32(nk + NK_SUBKEYS)? == 0 {
            return Ok(found);
        }
        let mut lists = vec![(self.u32(nk + NK_SUBKEY_LIST)?, 0)];
        while let Some((offset, depth)) = lists.pop() {
            let list = Self::cell(offset);
            let count = self.u16(list + 2)? as usize;
            let step = match self.signature(list) {
                b"lf" | b"lh" => 8,
                b"li" => 4,
                b"ri" if depth < 2 => {
                    for i in 0..count {
                        lists.push((self.u32(list + 4 + 4 * i)?, depth + 1));
                    }
                    continue;
                }
                _ => return Err(format!("no list of keys at {list:#x}")),
            };
            for i in 0..count {
                found.push(Self::cell(self.u32(list + 4 + step * i)?));
            }
        }
        Ok(found)
    }

    /// Where the data of the value at `vk` lies: one piece, or the segments of big data
    fn data(&self, vk: usize) -> Result<Vec<Range<usize>>, String> {
        let len = self.u32(vk + VK_DATA_LEN)?;
        if len & DATA_IN_PLACE != 0 || len == 0 {
            return Ok(Vec::new()); // up to 4 bytes: too short for a path
        }
        let len = len as usize;
        let cell = Self::cell(self.u32(vk + VK_DATA)?);
        let mut pieces = Vec::new();
        if len > BIG_DATA && self.signature(cell) == b"db" {
            let list = Self::cell(self.u32(cell + 4)?);
            let mut left = len;
            for i in 0..self.u16(cell + 2)? as usize {
                let piece = Self::cell(self.u32(list + 4 * i)?);
                let part = left.min(BIG_DATA);
                pieces.push(piece..piece + part);
                left -= part;
            }
        } else {
            pieces.push(cell..cell + len);
        }
        match pieces.iter().find(|p| p.end > self.bytes.len()) {
            Some(p) => Err(format!("data beyond the end at {:#x}", p.start)),
            None => Ok(pieces),
        }
    }

    /// Rewrites the drive in the characters at `places` (`width` bytes each); how many were found
    fn change_drive(&mut self, places: &[usize], width: usize) -> usize {
        let char_at = |b: &[u8], at: usize| {
            if width == 1 || b.get(at + 1) == Some(&0) {
                b.get(at).copied().unwrap_or(0)
            } else {
                0
            }
        };
        let mut changed = 0;
        for i in 0..places.len().saturating_sub(2) {
            let letter = char_at(&self.bytes, places[i]);
            if letter.eq_ignore_ascii_case(&IMAGE_DRIVE)
                && char_at(&self.bytes, places[i + 1]) == b':'
                && char_at(&self.bytes, places[i + 2]) == b'\\'
                && (i == 0 || !char_at(&self.bytes, places[i - 1]).is_ascii_alphanumeric())
            {
                self.bytes[places[i]] = if letter.is_ascii_lowercase() {
                    SYSTEM_DRIVE.to_ascii_lowercase()
                } else {
                    SYSTEM_DRIVE
                };
                changed += 1;
            }
        }
        changed
    }

    fn change_value(&mut self, vk: usize) -> Result<usize, String> {
        let name_len = self.u16(vk + VK_NAME_LEN)? as usize;
        let width = if self.u16(vk + VK_FLAGS)? & VK_FLAG_LATIN1 != 0 {
            1
        } else {
            2
        };
        let name = vk + VK_NAME..vk + VK_NAME + name_len;
        if name.end > self.bytes.len() {
            return Err(format!("name beyond the end at {vk:#x}"));
        }
        let mut changed = self.change_drive(&name.step_by(width).collect::<Vec<_>>(), width);
        if matches!(
            self.u32(vk + VK_TYPE)?,
            REG_SZ | REG_EXPAND_SZ | REG_MULTI_SZ
        ) {
            // The segments have even lengths: no character is cut in two.
            let text: Vec<usize> = self
                .data(vk)?
                .into_iter()
                .flat_map(|p| p.step_by(2))
                .collect();
            changed += self.change_drive(&text, 2);
        }
        Ok(changed)
    }

    fn change_all(&mut self) -> Result<usize, String> {
        let mut changed = 0;
        let mut keys = vec![(Self::cell(self.u32(ROOT_CELL)?), 0)];
        while let Some((nk, depth)) = keys.pop() {
            if self.signature(nk) != b"nk" || depth > DEEPEST {
                return Err(format!("no key at {nk:#x}"));
            }
            let list = self.u32(nk + NK_VALUE_LIST)?;
            if list != NIL {
                for i in 0..self.u32(nk + NK_VALUES)? as usize {
                    let vk = Self::cell(self.u32(Self::cell(list) + 4 * i)?);
                    changed += self.change_value(vk)?;
                }
            }
            keys.extend(self.subkeys(nk)?.into_iter().map(|k| (k, depth + 1)));
        }
        Ok(changed)
    }
}

/// Rewrites the hives of the image with the folder `windows`. Doing it again changes nothing.
pub fn set_system_drive(windows: &Path) -> Result<usize, String> {
    let mut paths: Vec<PathBuf> = HIVES.iter().map(|name| windows.join(name)).collect();
    paths.extend(
        windows
            .parent()
            .map(|drive| drive.join(NEW_USERS_HIVE))
            .filter(|p| p.exists()),
    );
    let mut total = 0;
    for path in paths {
        let say = |e: &dyn std::fmt::Display| format!("{}: {e}", path.display());
        let mut hive = Hive::new(fs::read(&path).map_err(|e| say(&e))?).map_err(|e| say(&e))?;
        let changed = hive.change_all().map_err(|e| say(&e))?;
        if changed > 0 {
            // A new file takes the old one's place, whole or not at all. Other links keep the old.
            let new = path.with_extension("new");
            let mut file = File::create(&new).map_err(|e| say(&e))?;
            file.write_all(&hive.bytes).map_err(|e| say(&e))?;
            file.sync_all().map_err(|e| say(&e))?;
            fs::rename(&new, &path).map_err(|e| say(&e))?;
        }
        total += changed;
    }
    Ok(total)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Puts a cell behind the others; its offset
    fn put(bytes: &mut Vec<u8>, content: &[u8]) -> u32 {
        let offset = (bytes.len() - BASE_BLOCK) as u32;
        let size = (content.len() + CELL_HEADER).next_multiple_of(8);
        bytes.extend((-(size as i32)).to_le_bytes());
        bytes.extend(content);
        bytes.resize(BASE_BLOCK + offset as usize + size, 0);
        offset
    }

    fn wide(text: &str) -> Vec<u8> {
        text.encode_utf16().flat_map(u16::to_le_bytes).collect()
    }

    fn value(bytes: &mut Vec<u8>, name: &str, kind: u32, data: &[u8]) -> u32 {
        let at = if data.len() > BIG_DATA {
            let pieces: Vec<u8> = data
                .chunks(BIG_DATA)
                .flat_map(|c| put(bytes, c).to_le_bytes())
                .collect();
            let list = put(bytes, &pieces);
            let mut db = b"db".to_vec();
            db.extend(((pieces.len() / 4) as u16).to_le_bytes());
            db.extend(list.to_le_bytes());
            put(bytes, &db)
        } else {
            put(bytes, data)
        };
        let mut vk = b"vk".to_vec();
        vk.extend((name.len() as u16).to_le_bytes());
        vk.extend((data.len() as u32).to_le_bytes());
        vk.extend(at.to_le_bytes());
        vk.extend(kind.to_le_bytes());
        vk.extend(VK_FLAG_LATIN1.to_le_bytes());
        vk.extend([0; 2]);
        vk.extend(name.as_bytes());
        put(bytes, &vk)
    }

    fn key(bytes: &mut Vec<u8>, values: &[u32], subkeys: &[u32]) -> u32 {
        let list: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
        let list = if values.is_empty() {
            NIL
        } else {
            put(bytes, &list)
        };
        let mut lh = b"lh".to_vec();
        lh.extend((subkeys.len() as u16).to_le_bytes());
        lh.extend(
            subkeys
                .iter()
                .flat_map(|k| [k.to_le_bytes(), [0; 4]].concat()),
        );
        let children = put(bytes, &lh);
        let mut nk = b"nk".to_vec();
        nk.resize(76, 0);
        nk[NK_SUBKEYS..NK_SUBKEYS + 4].copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
        nk[NK_SUBKEY_LIST..NK_SUBKEY_LIST + 4].copy_from_slice(&children.to_le_bytes());
        nk[NK_VALUES..NK_VALUES + 4].copy_from_slice(&(values.len() as u32).to_le_bytes());
        nk[NK_VALUE_LIST..NK_VALUE_LIST + 4].copy_from_slice(&list.to_le_bytes());
        put(bytes, &nk)
    }

    fn sample() -> (Vec<u8>, usize) {
        let mut b = vec![0; BASE_BLOCK];
        b[..4].copy_from_slice(b"regf");
        let long = " ".repeat(BIG_DATA / 2 - 1) + "X:\\Windows"; // the drive across two segments
        let values = [
            value(&mut b, "path", REG_SZ, &wide("X:\\Windows\0")),
            value(
                &mut b,
                "two",
                REG_EXPAND_SZ,
                &wide("\"x:\\a.exe\",X:\\b.dll\0"),
            ),
            value(&mut b, "X:\\lib.dll", REG_MULTI_SZ, &wide("ABX:\\no\0\0")),
            value(&mut b, "bytes", 3, &wide("X:\\stays")),
            value(&mut b, "long", REG_SZ, &wide(&long)),
        ];
        let child = key(&mut b, &values[2..], &[]);
        let root = key(&mut b, &values[..2], &[child]);
        b[ROOT_CELL..ROOT_CELL + 4].copy_from_slice(&root.to_le_bytes());
        (b, 5)
    }

    #[test]
    fn paths_in_strings_and_names_move_to_the_system_drive() {
        let (bytes, expected) = sample();
        let before = bytes.clone();
        let mut hive = Hive::new(bytes).unwrap();
        assert_eq!(hive.change_all(), Ok(expected));
        assert_eq!(hive.bytes.len(), before.len());
        let differ = hive.bytes.iter().zip(&before).filter(|(a, b)| a != b);
        assert_eq!(differ.count(), expected, "only the letters change");
        let has = |text: &[u8]| hive.bytes.windows(text.len()).any(|w| w == text);
        assert!(has(&wide("C:\\Windows")) && has(&wide("\"c:\\a.exe\",C:\\b.dll")));
        assert!(has(b"C:\\lib.dll") && has(&wide("ABX:\\no")) && has(&wide("X:\\stays")));
        assert_eq!(hive.change_all(), Ok(0), "a second time changes nothing");
    }

    #[test]
    fn a_damaged_hive_is_refused() {
        assert!(Hive::new(b"MZ..".to_vec()).is_err());
        let (mut bytes, _) = sample();
        let end = bytes.len();
        bytes.truncate(end - 80);
        assert!(Hive::new(bytes).unwrap().change_all().is_err());
    }
}
