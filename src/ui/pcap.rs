//! Writes captured transfers as a classic pcap file with the USBPcap link type (249), the
//! format Wireshark reads for USB captures on Windows. Each record is the 27-byte USBPcap
//! packet header (28 for control transfers, which add the stage byte) followed by the data.

use super::state::Packet;

const LINKTYPE_USBPCAP: u32 = 249;
const URB_FUNCTION_CONTROL_TRANSFER: u16 = 0x0008;
const URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER: u16 = 0x0009;
const TRANSFER_INTERRUPT: u8 = 1;
const TRANSFER_CONTROL: u8 = 2;
const TRANSFER_BULK: u8 = 3;
const STAGE_SETUP: u8 = 0;
const STAGE_COMPLETE: u8 = 3;

fn header(
    out: &mut Vec<u8>,
    len: u16,
    irp: u64,
    function: u16,
    info: u8,
    device: u16,
    ep: u8,
    transfer: u8,
    data_len: u32,
    stage: Option<u8>,
) {
    out.extend(len.to_le_bytes());
    out.extend(irp.to_le_bytes());
    out.extend(0u32.to_le_bytes()); // USBD_STATUS_SUCCESS
    out.extend(function.to_le_bytes());
    out.push(info);
    out.extend(1u16.to_le_bytes()); // bus
    out.extend(device.to_le_bytes());
    out.push(ep);
    out.push(transfer);
    out.extend(data_len.to_le_bytes());
    if let Some(s) = stage {
        out.push(s);
    }
}

/// Builds the file. `device_no` numbers devices 1, 2, … in order of first appearance;
/// `epoch_offset_us` turns the performance-counter microseconds into Unix time.
pub fn build(packets: &[&Packet], epoch_offset_us: i128) -> Vec<u8> {
    let mut f = Vec::with_capacity(24 + packets.len() * 48);
    f.extend(0xa1b2_c3d4u32.to_le_bytes());
    f.extend(2u16.to_le_bytes());
    f.extend(4u16.to_le_bytes());
    f.extend(0i32.to_le_bytes());
    f.extend(0u32.to_le_bytes());
    f.extend(65_535u32.to_le_bytes());
    f.extend(LINKTYPE_USBPCAP.to_le_bytes());
    let mut devices: Vec<&str> = Vec::new();
    let mut irp = 0u64;
    for p in packets {
        let dev = match devices.iter().position(|d| *d == p.device) {
            Some(i) => i + 1,
            None => {
                devices.push(&p.device);
                devices.len()
            }
        } as u16;
        let mut rec = Vec::with_capacity(28 + p.data.len().max(8));
        match (p.kind, p.setup) {
            ("ctrl", Some(setup)) => {
                let ep = setup[0] & 0x80; // a control transfer's direction is in its setup
                if p.dir_in {
                    header(
                        &mut rec,
                        28,
                        irp,
                        URB_FUNCTION_CONTROL_TRANSFER,
                        1,
                        dev,
                        ep,
                        TRANSFER_CONTROL,
                        p.data.len() as u32,
                        Some(STAGE_COMPLETE),
                    );
                    rec.extend(&p.data);
                } else {
                    irp += 1;
                    header(
                        &mut rec,
                        28,
                        irp,
                        URB_FUNCTION_CONTROL_TRANSFER,
                        0,
                        dev,
                        ep,
                        TRANSFER_CONTROL,
                        8,
                        Some(STAGE_SETUP),
                    );
                    rec.extend(setup);
                }
            }
            _ => {
                irp += 1;
                let transfer = if p.kind == "bulk" {
                    TRANSFER_BULK
                } else {
                    TRANSFER_INTERRUPT
                };
                header(
                    &mut rec,
                    27,
                    irp,
                    URB_FUNCTION_BULK_OR_INTERRUPT_TRANSFER,
                    if p.dir_in { 1 } else { 0 },
                    dev,
                    p.ep,
                    transfer,
                    p.data.len() as u32,
                    None,
                );
                rec.extend(&p.data);
            }
        }
        let ts = (p.t_us as i128 + epoch_offset_us).max(0) as u128;
        f.extend(((ts / 1_000_000) as u32).to_le_bytes());
        f.extend(((ts % 1_000_000) as u32).to_le_bytes());
        f.extend((rec.len() as u32).to_le_bytes());
        f.extend((rec.len() as u32).to_le_bytes());
        f.extend(rec);
    }
    f
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pk(dir_in: bool, kind: &'static str, setup: Option<[u8; 8]>, data: &[u8]) -> Packet {
        Packet {
            no: 1,
            device: "USB\\A".into(),
            t_us: 2_500_000,
            dir_in,
            ep: 0x81,
            kind,
            class: 3,
            setup,
            len: data.len() as u32,
            data: data.to_vec(),
        }
    }

    #[test]
    fn writes_a_usbpcap_file() {
        let s = [0x80, 6, 0, 1, 0, 0, 18, 0];
        let a = pk(false, "ctrl", Some(s), &[]);
        let b = pk(true, "ctrl", Some(s), &[18, 1, 0, 2]);
        let c = pk(true, "intr", None, &[1, 8, 0, 0x15, 0, 0, 0, 0, 0]);
        let f = build(&[&a, &b, &c], 1_700_000_000_000_000);
        assert_eq!(&f[0..4], &0xa1b2_c3d4u32.to_le_bytes());
        assert_eq!(u32::from_le_bytes(f[20..24].try_into().unwrap()), 249);
        // first record: setup stage, 28-byte header + 8 setup bytes
        let incl = u32::from_le_bytes(f[32..36].try_into().unwrap());
        assert_eq!(incl, 36);
        assert_eq!(u16::from_le_bytes(f[40..42].try_into().unwrap()), 28);
        assert_eq!(f[40 + 27], STAGE_SETUP);
        assert_eq!(&f[40 + 28..40 + 36], &s);
        // timestamps: 1 700 000 002.5 s
        assert_eq!(
            u32::from_le_bytes(f[24..28].try_into().unwrap()),
            1_700_000_002
        );
        assert_eq!(u32::from_le_bytes(f[28..32].try_into().unwrap()), 500_000);
    }
}
