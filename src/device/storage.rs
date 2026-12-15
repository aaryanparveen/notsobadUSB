//! Storage and volume metadata. HARD RULE: nothing here opens or reads a file on the
//! device, and nothing here causes a filesystem to be mounted. Disk handles are opened
//! with zero access (property/geometry/layout queries); label/FS/free-space queries are
//! only made for volumes Windows has already mounted (they would trigger a mount).

use windows_sys::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW, GetVolumeInformationW,
    GetVolumePathNamesForVolumeNameW,
};
use windows_sys::Win32::System::Ioctl::GUID_DEVINTERFACE_DISK;

use super::cfg;
use crate::win::{from_wide, guid_at, guid_str, ioctl, le32, le64, multi_sz, open_device, wide};

const IOCTL_STORAGE_QUERY_PROPERTY: u32 = 0x002D_1400;
const IOCTL_STORAGE_GET_DEVICE_NUMBER: u32 = 0x002D_1080;
const IOCTL_STORAGE_GET_HOTPLUG_INFO: u32 = 0x002D_0C14;
const IOCTL_DISK_GET_DRIVE_GEOMETRY_EX: u32 = 0x0007_00A0;
const IOCTL_DISK_GET_DRIVE_LAYOUT_EX: u32 = 0x0007_0050;
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

#[derive(Clone, Debug)]
pub struct Partition {
    pub number: u32,
    pub offset: u64,
    pub length: u64,
    pub kind: String,
    pub name: String,
}

#[derive(Clone, Debug, Default)]
pub struct DiskInfo {
    pub instance: String,
    pub path: String,
    pub vendor: Option<String>,
    pub product: Option<String>,
    pub revision: Option<String>,
    pub serial: Option<String>,
    pub bus_type: Option<u32>,
    pub removable: Option<bool>,
    pub command_queueing: Option<bool>,
    pub device_type: Option<u8>,
    pub disk_number: Option<u32>,
    pub size: Option<u64>,
    pub bytes_per_sector: Option<u32>,
    pub media_type: Option<u32>,
    pub hotplug: Option<(bool, bool, bool)>,
    pub partition_style: Option<String>,
    pub disk_id: Option<String>,
    pub partitions: Vec<Partition>,
    pub volumes: Vec<VolumeInfo>,
    pub errors: Vec<String>,
}

#[derive(Clone, Debug, Default)]
pub struct VolumeInfo {
    pub guid_path: String,
    pub mount_points: Vec<String>,
    pub label: Option<String>,
    pub filesystem: Option<String>,
    pub serial: Option<u32>,
    pub max_component: Option<u32>,
    pub flags: Option<u32>,
    pub total: Option<u64>,
    pub free: Option<u64>,
}

pub fn bus_type_name(t: u32) -> &'static str {
    match t {
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        4 => "IEEE 1394",
        5 => "SSA",
        6 => "Fibre Channel",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        12 => "SD",
        13 => "MMC",
        14 => "Virtual",
        15 => "File-backed virtual",
        16 => "Storage Spaces",
        17 => "NVMe",
        18 => "SCM",
        19 => "UFS",
        _ => "Unknown",
    }
}

fn cstr_at(b: &[u8], off: u32) -> Option<String> {
    let off = off as usize;
    if off == 0 || off >= b.len() {
        return None;
    }
    let end = b[off..]
        .iter()
        .position(|&c| c == 0)
        .map(|e| off + e)
        .unwrap_or(b.len());
    let s = crate::win::sanitize(&String::from_utf8_lossy(&b[off..end]));
    (!s.is_empty()).then_some(s)
}

fn gpt_type_name(g: &str) -> &'static str {
    match g {
        "c12a7328-f81f-11d2-ba4b-00a0c93ec93b" => "EFI system",
        "e3c9e316-0b5c-4db8-817d-f92df00215ae" => "Microsoft reserved",
        "ebd0a0a2-b9e5-4433-87c0-68b6b72699c7" => "Basic data",
        "de94bba4-06d1-4d40-a16a-bfd50179d6ac" => "Windows recovery",
        "0fc63daf-8483-4772-8e79-3d69d8477de4" => "Linux filesystem",
        "0657fd6d-a4ab-43c4-84e5-0933c84b4f4f" => "Linux swap",
        "48465300-0000-11aa-aa11-00306543ecac" => "Apple HFS+",
        "7c3457ef-0000-11aa-aa11-00306543ecac" => "Apple APFS",
        _ => "",
    }
}

fn mbr_type_name(t: u8) -> &'static str {
    match t {
        0x01 => "FAT12",
        0x04 | 0x06 | 0x0E => "FAT16",
        0x0B | 0x0C => "FAT32",
        0x07 => "NTFS / exFAT",
        0x0F | 0x05 => "Extended",
        0x82 => "Linux swap",
        0x83 => "Linux",
        0xEE => "GPT protective",
        0xEF => "EFI system",
        0x00 => "Empty",
        _ => "Other",
    }
}

pub fn read_disk(instance: &str, path: &str) -> DiskInfo {
    let mut d = DiskInfo {
        instance: instance.to_string(),
        path: path.to_string(),
        ..Default::default()
    };
    let Some(h) = open_device(path) else {
        d.errors.push("could not open disk interface".into());
        return d;
    };
    // STORAGE_PROPERTY_QUERY { PropertyId = StorageDeviceProperty(0), QueryType = Standard(0) }
    let q = [0u8; 12];
    let mut buf = vec![0u8; 4096];
    match ioctl(&h, IOCTL_STORAGE_QUERY_PROPERTY, &q, &mut buf) {
        Ok(n) if n >= 36 => {
            let b = &buf[..n];
            d.device_type = Some(b[8]);
            d.removable = Some(b[10] != 0);
            d.command_queueing = Some(b[11] != 0);
            d.vendor = cstr_at(b, le32(b, 12));
            d.product = cstr_at(b, le32(b, 16));
            d.revision = cstr_at(b, le32(b, 20));
            d.serial = cstr_at(b, le32(b, 24));
            d.bus_type = Some(le32(b, 28));
        }
        Ok(_) => d.errors.push("storage property: short".into()),
        Err(e) => d.errors.push(format!("storage property: error {e}")),
    }
    let mut num = [0u8; 12];
    if ioctl(&h, IOCTL_STORAGE_GET_DEVICE_NUMBER, &[], &mut num).is_ok() {
        d.disk_number = Some(le32(&num, 4));
    }
    let mut hp = [0u8; 8];
    if ioctl(&h, IOCTL_STORAGE_GET_HOTPLUG_INFO, &[], &mut hp).is_ok() {
        d.hotplug = Some((hp[4] != 0, hp[5] != 0, hp[6] != 0));
    }
    let mut geo = [0u8; 256];
    if let Ok(n) = ioctl(&h, IOCTL_DISK_GET_DRIVE_GEOMETRY_EX, &[], &mut geo) {
        if n >= 32 {
            d.media_type = Some(le32(&geo, 8));
            d.bytes_per_sector = Some(le32(&geo, 20));
            d.size = Some(le64(&geo, 24));
        }
    }
    let mut lay = vec![0u8; 48 + 144 * 128];
    match ioctl(&h, IOCTL_DISK_GET_DRIVE_LAYOUT_EX, &[], &mut lay) {
        Ok(n) if n >= 48 => {
            let style = le32(&lay, 0);
            let count = le32(&lay, 4) as usize;
            match style {
                0 => {
                    d.partition_style = Some("MBR".into());
                    d.disk_id = Some(format!("{:08X}", le32(&lay, 8)));
                }
                1 => {
                    d.partition_style = Some("GPT".into());
                    d.disk_id = guid_at(&lay, 8).map(|g| guid_str(&g));
                }
                _ => d.partition_style = Some("RAW".into()),
            }
            for i in 0..count.min(128) {
                let o = 48 + i * 144;
                if o + 144 > n {
                    break;
                }
                let p = &lay[o..o + 144];
                let length = le64(p, 16);
                if length == 0 {
                    continue;
                }
                let (kind, name) = match le32(p, 0) {
                    0 => {
                        let t = p[32];
                        (format!("0x{t:02X} {}", mbr_type_name(t)), String::new())
                    }
                    1 => {
                        let g = guid_at(p, 32).map(|g| guid_str(&g)).unwrap_or_default();
                        let units: Vec<u16> = p[72..144]
                            .chunks_exact(2)
                            .map(|c| u16::from_le_bytes([c[0], c[1]]))
                            .collect();
                        let label = gpt_type_name(&g);
                        (
                            if label.is_empty() {
                                g
                            } else {
                                label.to_string()
                            },
                            from_wide(&units),
                        )
                    }
                    _ => ("raw".into(), String::new()),
                };
                d.partitions.push(Partition {
                    number: le32(p, 24),
                    offset: le64(p, 8),
                    length,
                    kind,
                    name,
                });
            }
        }
        Ok(_) => {}
        Err(e) => d.errors.push(format!("drive layout: error {e}")),
    }
    if let Some(n) = d.disk_number {
        d.volumes = volumes_on_disk(n);
    }
    d
}

/// Volumes whose extents live on physical disk `disk_number`.
pub fn volumes_on_disk(disk_number: u32) -> Vec<VolumeInfo> {
    let mut out = Vec::new();
    let mut name = [0u16; 260];
    let find = unsafe { FindFirstVolumeW(name.as_mut_ptr(), name.len() as u32) };
    if find == windows_sys::Win32::Foundation::INVALID_HANDLE_VALUE {
        return out;
    }
    loop {
        let vol = from_wide(&name); // \\?\Volume{guid}\
        let dev = vol.trim_end_matches('\\');
        if let Some(h) = open_device(dev) {
            let mut ext = [0u8; 8 + 24 * 8];
            if let Ok(n) = ioctl(&h, IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS, &[], &mut ext) {
                let count = le32(&ext, 0) as usize;
                let on_disk = (0..count.min(8))
                    .any(|i| 8 + i * 24 + 4 <= n && le32(&ext, 8 + i * 24) == disk_number);
                if on_disk {
                    out.push(volume_info(&vol));
                }
            }
        }
        if unsafe { FindNextVolumeW(find, name.as_mut_ptr(), name.len() as u32) } == 0 {
            break;
        }
    }
    unsafe { FindVolumeClose(find) };
    out
}

fn volume_info(guid_path: &str) -> VolumeInfo {
    let w = wide(guid_path);
    let mut v = VolumeInfo {
        guid_path: guid_path.to_string(),
        ..Default::default()
    };
    let mut paths = [0u16; 1024];
    let mut ret = 0u32;
    if unsafe {
        GetVolumePathNamesForVolumeNameW(
            w.as_ptr(),
            paths.as_mut_ptr(),
            paths.len() as u32,
            &mut ret,
        )
    } != 0
    {
        v.mount_points = multi_sz(&paths[..(ret as usize).min(paths.len())]);
    }
    // GetVolumeInformationW / GetDiskFreeSpaceExW open the root directory, which makes
    // Windows mount the filesystem. Only ask volumes Windows has already mounted.
    if v.mount_points.is_empty() {
        return v;
    }
    let mut label = [0u16; 261];
    let mut fs = [0u16; 261];
    let (mut serial, mut maxc, mut flags) = (0u32, 0u32, 0u32);
    if unsafe {
        GetVolumeInformationW(
            w.as_ptr(),
            label.as_mut_ptr(),
            label.len() as u32,
            &mut serial,
            &mut maxc,
            &mut flags,
            fs.as_mut_ptr(),
            fs.len() as u32,
        )
    } != 0
    {
        let l = from_wide(&label);
        v.label = (!l.is_empty()).then_some(l);
        v.filesystem = Some(from_wide(&fs));
        v.serial = Some(serial);
        v.max_component = Some(maxc);
        v.flags = Some(flags);
    }
    let (mut avail, mut total, mut free) = (0u64, 0u64, 0u64);
    if unsafe { GetDiskFreeSpaceExW(w.as_ptr(), &mut avail, &mut total, &mut free) } != 0 {
        v.total = Some(total);
        v.free = Some(free);
    }
    v
}

/// Disk info for every disk interface on `instance` (a USBSTOR/UASPSTOR/SCSI disk node).
pub fn read(instance: &str) -> Vec<DiskInfo> {
    cfg::interfaces_of(&GUID_DEVINTERFACE_DISK, instance)
        .iter()
        .map(|p| read_disk(instance, p))
        .collect()
}

/// Names for the volume flag bits that matter for triage.
pub fn volume_flag_names(f: u32) -> Vec<&'static str> {
    const FLAGS: [(u32, &str); 8] = [
        (0x0008_0000, "read-only"),
        (0x0000_0002, "case-preserving"),
        (0x0000_0008, "persistent ACLs"),
        (0x0000_0010, "compression"),
        (0x0002_0000, "encryption"),
        (0x0004_0000, "named streams"),
        (0x0000_8000, "reparse points"),
        (0x2000_0000, "DAX"),
    ];
    FLAGS
        .iter()
        .filter(|(b, _)| f & b != 0)
        .map(|(_, n)| *n)
        .collect()
}
