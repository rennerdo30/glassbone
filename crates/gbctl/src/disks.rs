//! The disks of the computer, for the kernel: what Linux says about them, how they are divided, and on which partition drive C: is.

use glassbone_uapi::{
    GB_DISK_CACHES, GB_DISK_GPT, GB_DISK_MBR, GB_DISK_PARTITIONS_MOST, GB_DISK_RAW,
    GB_DISK_READ_ONLY, GB_DISK_REMOVABLE, GB_DISK_ROTATES, GB_DISK_TRIMS, GB_DISK_UNPLUGGED,
    GB_DISKS_MOST, GLASSBONE_IOC_SET_DISK, GbDiskInfo, GbDiskPartition,
};
use std::fs::{self, File};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::path::{Path, PathBuf};

const BLOCKS: &str = "/sys/block";
const MOUNTS: &str = "/proc/self/mountinfo";
/// What Linux counts in, whatever the disk has
const LINUX_SECTOR: u64 = 512;

// STORAGE_BUS_TYPE
const BUS_SCSI: u32 = 1;
const BUS_USB: u32 = 7;
const BUS_SATA: u32 = 11;
const BUS_SD: u32 = 12;
const BUS_VIRTUAL: u32 = 14;
const BUS_NVME: u32 = 17;

/// The table of partitions at the start of a disk
#[derive(Debug, Default, PartialEq)]
struct Table {
    style: u32,
    id: [u8; 16],
    first_usable: u64,
    usable: u64,
    most: u32,
    partitions: Vec<Partition>,
}

#[derive(Clone, Debug, Default, PartialEq)]
struct Partition {
    start: u64,
    length: u64,
    attributes: u64,
    kind: [u8; 16],
    id: [u8; 16],
    name: Vec<u16>,
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(data.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(data.get(at..at + 8)?.try_into().ok()?))
}

fn id_at(data: &[u8], at: usize) -> Option<[u8; 16]> {
    data.get(at..at + 16)?.try_into().ok()
}

/// A table of the UEFI kind: `read(offset, bytes)` gives a piece of the disk.
fn read_gpt(sector: u64, read: &dyn Fn(u64, usize) -> io::Result<Vec<u8>>) -> Option<Table> {
    const MOST_ENTRY: u32 = 4096;
    let head = read(sector, sector as usize).ok()?;
    if head.get(..8)? != b"EFI PART" {
        return None;
    }
    let first = u64_at(&head, 40)?;
    let last = u64_at(&head, 48)?;
    let count = u32_at(&head, 80)?.min(GB_DISK_PARTITIONS_MOST);
    let size = u32_at(&head, 84)?;
    if !(128..=MOST_ENTRY).contains(&size) || last < first {
        return None;
    }
    let entries_at = u64_at(&head, 72)?.checked_mul(sector)?;
    let entries = read(entries_at, count as usize * size as usize).ok()?;
    let mut partitions = Vec::new();
    for entry in entries.chunks_exact(size as usize) {
        let kind = id_at(entry, 0)?;
        let (start, end) = (u64_at(entry, 32)?, u64_at(entry, 40)?);
        if kind == [0; 16] || end < start {
            continue;
        }
        partitions.push(Partition {
            start: start.checked_mul(sector)?,
            length: (end - start + 1).checked_mul(sector)?,
            attributes: u64_at(entry, 48)?,
            kind,
            id: id_at(entry, 16)?,
            name: entry[56..128]
                .as_chunks::<2>()
                .0
                .iter()
                .map(|&unit| u16::from_le_bytes(unit))
                .collect(),
        });
    }
    partitions.sort_by_key(|p| p.start);
    Some(Table {
        style: GB_DISK_GPT,
        id: id_at(&head, 56)?,
        first_usable: first.checked_mul(sector)?,
        usable: (last - first + 1).checked_mul(sector)?,
        most: count,
        partitions,
    })
}

/// The four places of an old table. Those inside of an extended partition are left out, Windows sees one large one there.
fn read_mbr(sector: u64, start: &[u8]) -> Option<Table> {
    const PLACES: usize = 446;
    if start.get(510..512)? != [0x55, 0xaa] {
        return None;
    }
    let mut id = [0; 16];
    id[..4].copy_from_slice(&start[440..444]);
    let mut partitions = Vec::new();
    for place in start[PLACES..510].as_chunks::<16>().0 {
        let sectors = u64::from(u32_at(place, 12)?);
        if place[4] == 0 || sectors == 0 {
            continue;
        }
        let mut kind = [0; 16];
        kind[0] = place[4];
        partitions.push(Partition {
            start: u64::from(u32_at(place, 8)?) * sector,
            length: sectors * sector,
            kind,
            ..Default::default()
        });
    }
    // The first sector of a file system looks the same, but has no such places.
    (!partitions.is_empty()).then_some(Table {
        style: GB_DISK_MBR,
        id,
        partitions,
        ..Default::default()
    })
}

fn read_table(device: &Path, sector: u64) -> Table {
    let raw = Table {
        style: GB_DISK_RAW,
        ..Default::default()
    };
    let Ok(file) = File::open(device) else {
        return raw;
    };
    let read = |at: u64, bytes: usize| {
        let mut data = vec![0; bytes];
        file.read_exact_at(&mut data, at).map(|()| data)
    };
    read_gpt(sector, &read)
        .or_else(|| read_mbr(sector, &read(0, LINUX_SECTOR as usize).ok()?))
        .unwrap_or(raw)
}

fn text(folder: &Path, name: &str) -> String {
    fs::read(folder.join(name))
        .map(|bytes| String::from_utf8_lossy(&bytes).trim().to_string())
        .unwrap_or_default()
}

fn number(folder: &Path, name: &str) -> u64 {
    text(folder, name).parse().unwrap_or(0)
}

/// How the disk is connected, from the way to it: `/sys/devices/pci0000:00/.../nvme/nvme0/nvme0n1`
fn bus_of(way: &str) -> u32 {
    let has = |part: &str| way.split('/').any(|piece| piece.starts_with(part));
    if has("nvme") {
        BUS_NVME
    } else if has("usb") {
        BUS_USB
    } else if has("ata") {
        BUS_SATA
    } else if has("mmc") {
        BUS_SD
    } else if has("virtio") {
        BUS_VIRTUAL
    } else {
        BUS_SCSI
    }
}

/// The letters that Windows can show, cut to the room there is
fn put(room: &mut [u8], text: &str) {
    let most = room.len() - 1;
    for (to, from) in room[..most]
        .iter_mut()
        .zip(text.bytes().filter(|b| (b' '..=b'~').contains(b)))
    {
        *to = from;
    }
}

fn describe(folder: &Path, table: &Table, drive_c: u32) -> GbDiskInfo {
    let device = folder.join("device");
    let queue = folder.join("queue");
    let way = fs::canonicalize(folder).unwrap_or_default();
    let bus = bus_of(&way.to_string_lossy());
    let sector = number(&queue, "logical_block_size").max(LINUX_SECTOR) as u32;
    let mut flags = 0;
    let mut set = |is: bool, flag| flags |= if is { flag } else { 0 };
    set(number(&queue, "rotational") == 1, GB_DISK_ROTATES);
    set(number(folder, "removable") == 1, GB_DISK_REMOVABLE);
    set(bus == BUS_USB, GB_DISK_UNPLUGGED);
    set(number(folder, "ro") == 1, GB_DISK_READ_ONLY);
    set(number(&queue, "discard_max_bytes") > 0, GB_DISK_TRIMS);
    set(text(&queue, "write_cache") == "write back", GB_DISK_CACHES);
    let mut info = GbDiskInfo {
        bus,
        flags,
        style: table.style,
        bytes: number(folder, "size") * LINUX_SECTOR,
        sector,
        physical_sector: (number(&queue, "physical_block_size") as u32).max(sector),
        most_transfer: (number(&queue, "max_sectors_kb") * 1024) as u32,
        partitions: table.partitions.len() as u32,
        first_usable: table.first_usable,
        usable: table.usable,
        most_partitions: table.most,
        drive_c,
        id: table.id,
        ..Default::default()
    };
    let first_of = |names: &[&str]| {
        names
            .iter()
            .map(|name| text(&device, name))
            .find(|found| !found.is_empty())
            .unwrap_or_default()
    };
    // The vendor of a virtio disk is the number of its PCI device, and "ATA" is said of every SATA disk.
    let vendor = Some(text(&device, "vendor"))
        .filter(|v| !v.starts_with("0x") && v != "ATA")
        .unwrap_or_default();
    let product = Some(first_of(&["model", "name"]))
        .filter(|p| !p.is_empty())
        .unwrap_or_else(|| match bus {
            BUS_VIRTUAL => "VirtIO Disk".into(),
            _ => "Disk".into(),
        });
    let serial = Some(text(folder, "serial"))
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| first_of(&["serial"]));
    put(
        &mut info.linux_name,
        &folder.file_name().unwrap_or_default().to_string_lossy(),
    );
    put(&mut info.vendor, &vendor);
    put(&mut info.product, &product);
    put(
        &mut info.revision,
        &first_of(&["firmware_rev", "rev", "fwrev"]),
    );
    put(&mut info.serial, &serial);
    info
}

/// The device under a folder: that of the mount that the folder is in
fn device_under(mounts: &str, folder: &Path) -> Option<PathBuf> {
    let mut best: Option<(usize, PathBuf)> = None;
    for line in mounts.lines() {
        let Some((left, right)) = line.split_once(" - ") else {
            continue;
        };
        let (Some(at), Some(source)) = (left.split(' ').nth(4), right.split(' ').nth(1)) else {
            continue;
        };
        // Later mounts lie on top of earlier ones.
        if folder.starts_with(at) && best.as_ref().is_none_or(|(len, _)| at.len() >= *len) {
            best = Some((at.len(), PathBuf::from(source)));
        }
    }
    best.map(|(_, source)| source)
        .filter(|source| source.starts_with("/dev"))
}

/// The disk and the partition's number for Linux, through what lies between: `dm-0` of an encrypted one is on `nvme0n1p2`
fn on_disk(blocks: &Path, name: &str) -> Option<(String, u64)> {
    for disk in fs::read_dir(blocks).ok()?.flatten() {
        let folder = disk.path();
        if disk.file_name() == name {
            let below = fs::read_dir(folder.join("slaves")).ok()?.flatten().next();
            return match below {
                Some(below) => on_disk(blocks, &below.file_name().to_string_lossy()),
                None => Some((name.to_string(), 0)),
            };
        }
        if folder.join(name).join("partition").exists() {
            let start = number(&folder.join(name), "start") * LINUX_SECTOR;
            return Some((disk.file_name().to_string_lossy().into_owned(), start));
        }
    }
    None
}

/// Real disks: not those that Linux makes out of files, memory or other disks
fn real_disks(blocks: &Path) -> Vec<PathBuf> {
    let mut found: Vec<PathBuf> = fs::read_dir(blocks)
        .map(|entries| entries.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    found.retain(|folder| {
        let name = folder.file_name().unwrap_or_default().to_string_lossy();
        folder.join("device").exists() && !name.starts_with("sr") && number(folder, "size") > 0
    });
    // The disk with drive C: is not always the first one, but the order must stay the same from start to start.
    found.sort();
    found.truncate(GB_DISKS_MOST as usize);
    found
}

unsafe extern "C" {
    fn ioctl(fd: i32, request: u64, ...) -> i32;
}

/// Tells the kernel about all disks. `changes` is the folder with what Windows writes: drive C: is where that is.
pub fn tell(module: &File, changes: &Path) -> Result<usize, String> {
    let blocks = Path::new(BLOCKS);
    let mounts = fs::read_to_string(MOUNTS).unwrap_or_default();
    let home = device_under(&mounts, changes)
        .and_then(|device| device.canonicalize().ok())
        .and_then(|device| on_disk(blocks, &device.file_name()?.to_string_lossy()));
    let disks = real_disks(blocks);
    for (index, folder) in disks.iter().enumerate() {
        let name = folder.file_name().unwrap_or_default().to_string_lossy();
        let sector = number(&folder.join("queue"), "logical_block_size").max(LINUX_SECTOR);
        let table = read_table(&Path::new("/dev").join(&*name), sector);
        let drive_c = match &home {
            Some((disk, start)) if *disk == *name => table
                .partitions
                .iter()
                .position(|p| p.start == *start)
                .map_or(0, |at| at as u32 + 1),
            _ => 0,
        };
        let list: Vec<GbDiskPartition> = table.partitions.iter().map(as_kernel).collect();
        let mut info = describe(folder, &table, drive_c);
        info.number = index as u32;
        info.partition_list = list.as_ptr() as u64;
        if unsafe { ioctl(module.as_raw_fd(), GLASSBONE_IOC_SET_DISK, &raw const info) } < 0 {
            let error = io::Error::last_os_error();
            // Windows runs already, and knows its disks.
            if error.kind() == io::ErrorKind::ResourceBusy {
                break;
            }
            return Err(format!("the kernel does not take the disk {name}: {error}"));
        }
    }
    Ok(disks.len())
}

fn as_kernel(p: &Partition) -> GbDiskPartition {
    let mut name = [0; 36];
    for (to, from) in name.iter_mut().zip(&p.name) {
        *to = *from;
    }
    GbDiskPartition {
        start: p.start,
        length: p.length,
        attributes: p.attributes,
        kind: p.kind,
        id: p.id,
        name,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SECTOR: usize = 512;

    fn disk_with_gpt() -> Vec<u8> {
        let mut disk = vec![0u8; SECTOR * 64];
        let head = &mut disk[SECTOR..2 * SECTOR];
        head[..8].copy_from_slice(b"EFI PART");
        head[40..48].copy_from_slice(&34u64.to_le_bytes());
        head[48..56].copy_from_slice(&1000u64.to_le_bytes());
        head[56..72].copy_from_slice(&[7; 16]);
        head[72..80].copy_from_slice(&2u64.to_le_bytes());
        head[80..84].copy_from_slice(&128u32.to_le_bytes());
        head[84..88].copy_from_slice(&128u32.to_le_bytes());
        // The second one on the disk is the first one in the table.
        for (place, start, letter) in [(0, 500u64, b'b'), (3, 40, b'a')] {
            let entry = &mut disk[2 * SECTOR + place * 128..][..128];
            entry[..16].copy_from_slice(&[letter; 16]);
            entry[16..32].copy_from_slice(&[letter + 1; 16]);
            entry[32..40].copy_from_slice(&start.to_le_bytes());
            entry[40..48].copy_from_slice(&(start + 9).to_le_bytes());
            entry[56] = letter;
        }
        disk
    }

    fn reader(disk: &[u8]) -> impl Fn(u64, usize) -> io::Result<Vec<u8>> {
        move |at, bytes| {
            disk.get(at as usize..at as usize + bytes)
                .map(<[u8]>::to_vec)
                .ok_or_else(|| io::ErrorKind::UnexpectedEof.into())
        }
    }

    #[test]
    fn partitions_are_numbered_by_their_place_on_the_disk() {
        let disk = disk_with_gpt();
        let table = read_gpt(SECTOR as u64, &reader(&disk)).unwrap();
        assert_eq!(
            (table.style, table.id, table.most),
            (GB_DISK_GPT, [7; 16], 128)
        );
        assert_eq!((table.first_usable, table.usable), (34 * 512, 967 * 512));
        let found: Vec<_> = table
            .partitions
            .iter()
            .map(|p| (p.start, p.length, p.name[0]))
            .collect();
        assert_eq!(
            found,
            [
                (40 * 512, 5120, u16::from(b'a')),
                (500 * 512, 5120, u16::from(b'b'))
            ]
        );
    }

    #[test]
    fn a_damaged_table_is_none() {
        let mut disk = disk_with_gpt();
        disk[SECTOR + 84] = 1;
        assert_eq!(read_gpt(SECTOR as u64, &reader(&disk)), None);
        assert_eq!(read_gpt(SECTOR as u64, &reader(&[0; 600])), None);
    }

    #[test]
    fn an_old_table_has_four_places() {
        let mut start = [0u8; SECTOR];
        assert_eq!(read_mbr(512, &start), None);
        start[510..].copy_from_slice(&[0x55, 0xaa]);
        assert_eq!(
            read_mbr(512, &start),
            None,
            "a file system without partitions"
        );
        start[440..444].copy_from_slice(&[1, 2, 3, 4]);
        start[446 + 16 + 4] = 7;
        start[446 + 16 + 8..446 + 16 + 16].copy_from_slice(&[0, 8, 0, 0, 0, 16, 0, 0]);
        let table = read_mbr(512, &start).unwrap();
        assert_eq!(table.id[..5], [1, 2, 3, 4, 0]);
        let only = &table.partitions[0];
        assert_eq!(
            (only.start, only.length, only.kind[0]),
            (2048 * 512, 4096 * 512, 7)
        );
    }

    #[test]
    fn the_innermost_mount_has_the_folder() {
        let mounts = "21 1 254:2 / / rw,relatime shared:1 - ext4 /dev/vda2 rw\n\
                      30 21 0:25 / /run rw - tmpfs tmpfs rw\n\
                      40 21 0:40 /@home /home rw shared:2 - btrfs /dev/mapper/home rw,subvol=/@home\n";
        let under = |folder| device_under(mounts, Path::new(folder));
        assert_eq!(under("/var/lib/glassbone"), Some("/dev/vda2".into()));
        assert_eq!(under("/home/tom/x"), Some("/dev/mapper/home".into()));
        assert_eq!(under("/run/glassbone"), None, "memory is on no disk");
    }

    #[test]
    fn the_way_to_a_disk_says_how_it_is_connected() {
        for (way, bus) in [
            (
                "/sys/devices/pci0000:00/0000:01:00.0/nvme/nvme0/nvme0n1",
                BUS_NVME,
            ),
            (
                "/sys/devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda",
                BUS_SATA,
            ),
            (
                "/sys/devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host6/block/sdb",
                BUS_USB,
            ),
            (
                "/sys/devices/pci0000:00/0000:00:05.0/virtio2/block/vda",
                BUS_VIRTUAL,
            ),
            (
                "/sys/devices/platform/host1/target1:0:0/block/sdc",
                BUS_SCSI,
            ),
        ] {
            assert_eq!(bus_of(way), bus, "{way}");
        }
    }
}
