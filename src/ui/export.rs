//! Report export: one device's verdict, what a capture or the sandbox saw, its packets as a
//! Wireshark file and what it typed, saved together in Downloads. Only what you export stays.

use super::App;
use super::state::Packet;
use crate::win::json_str as j;

/// Writes `<base>.json`, `<base>.pcap` and `<base>.txt` into Downloads and opens the folder.
/// Returns what was written, or why not.
pub fn export(app: &App, id: &str) -> Result<String, String> {
    let dev = app.model.device(id).ok_or("no such device")?;
    let rep = dev.report.as_deref();
    let vidpid = rep
        .and_then(|r| r.vid.zip(r.pid))
        .map(|(v, p)| format!("{v:04x}-{p:04x}"))
        .unwrap_or_else(|| "device".into());
    let stamp = crate::win::local_timestamp().replace([':', '.', ' '], "-");
    let base = format!("notsobadusb-{vidpid}-{stamp}");
    let dir = super::packets::downloads();

    let mut o = String::from("{\n");
    let mut kv = |k: &str, v: String| o.push_str(&format!("  {}: {v},\n", j(k)));
    kv("tool", j("notsobadUSB"));
    kv("exported", j(&crate::win::local_timestamp()));
    kv("instance", j(id));
    if let Some(r) = rep {
        kv("title", j(&r.title));
        kv("vendor", j(&r.vendor_label));
        kv(
            "vid_pid",
            j(&r.vid
                .zip(r.pid)
                .map(|(v, p)| format!("{v:04X}:{p:04X}"))
                .unwrap_or_default()),
        );
        kv(
            "claimed_manufacturer",
            j(r.claimed_manufacturer.as_deref().unwrap_or("")),
        );
        kv(
            "claimed_product",
            j(r.claimed_product.as_deref().unwrap_or("")),
        );
        kv("serial", j(r.serial.as_deref().unwrap_or("")));
        kv("verdict", j(r.risk.level.label()));
        kv("score", r.risk.score.to_string());
        let reasons: Vec<String> = r
            .risk
            .reasons
            .iter()
            .map(|x| format!("{{\"weight\": {}, \"text\": {}}}", x.weight, j(&x.text)))
            .collect();
        kv("reasons", format!("[{}]", reasons.join(", ")));
    }
    let mut typed = String::new();
    if let Some(c) = &dev.capture {
        kv(
            "captured_in",
            j(if c.sandbox {
                "sandbox VM"
            } else {
                "capture driver (WinUSB)"
            }),
        );
        kv("keys", c.keys.to_string());
        kv("typed", j(&c.typed));
        typed = c.typed.clone();
        kv("listing_incomplete", c.listing_incomplete().to_string());
        let disks: Vec<String> = c
            .disks
            .iter()
            .map(|d| {
                format!(
                    "{{\"lun\": {}, \"vendor\": {}, \"product\": {}, \"revision\": {}, \"blocks\": {}, \"block_size\": {}, \"error\": {}}}",
                    d.lun, j(&d.vendor), j(&d.product), j(&d.revision), d.blocks, d.block_size, j(&d.error)
                )
            })
            .collect();
        kv("disks", format!("[{}]", disks.join(", ")));
        let vols: Vec<String> = c
            .volumes
            .iter()
            .map(|v| {
                format!(
                    "{{\"lun\": {}, \"index\": {}, \"scheme\": {}, \"type\": {}, \"fs\": {}, \"label\": {}, \"sectors\": {}}}",
                    v.lun, v.index, j(&v.scheme), j(&v.part_type), j(&v.fs), j(&v.label), v.sectors
                )
            })
            .collect();
        kv("volumes", format!("[{}]", vols.join(", ")));
        let files: Vec<String> = c
            .files
            .iter()
            .map(|f| {
                format!(
                    "{{\"path\": {}, \"dir\": {}, \"size\": {}, \"hidden\": {}, \"modified\": {}, \"flags\": [{}]}}",
                    j(&f.path),
                    f.dir,
                    f.size,
                    f.hidden,
                    j(&f.modified),
                    f.flags.iter().map(|x| j(x)).collect::<Vec<_>>().join(", ")
                )
            })
            .collect();
        kv("files", format!("[{}]", files.join(",\n    ")));
        kv("files_not_kept", c.files_dropped.to_string());
        kv(
            "network_signals",
            format!(
                "[{}]",
                c.net_flags
                    .iter()
                    .map(|x| j(x))
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        kv(
            "network",
            format!(
                "[{}]",
                c.net
                    .iter()
                    .map(|x| j(x))
                    .collect::<Vec<_>>()
                    .join(",\n    ")
            ),
        );
        kv("serial", j(&c.serial));
        kv(
            "defender",
            format!(
                "{{\"done\": {}, \"detections\": [{}]}}",
                c.av_done.is_some(),
                c.av.iter()
                    .map(|(l, v, p, t)| {
                        format!(
                            "{{\"unit\": {l}, \"volume\": {v}, \"path\": {}, \"threat\": {}}}",
                            j(p),
                            j(t)
                        )
                    })
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        );
        kv(
            "notes",
            format!(
                "[{}]",
                c.notes
                    .iter()
                    .chain(c.disk_notes.iter())
                    .map(|x| j(x))
                    .collect::<Vec<_>>()
                    .join(",\n    ")
            ),
        );
    }
    let packets: Vec<&Packet> = app
        .model
        .packets
        .iter()
        .filter(|p| p.device == id)
        .collect();
    kv("packets", packets.len().to_string());
    o.push_str(&format!(
        "  {}: {}\n}}\n",
        j("pcap"),
        j(&format!("{base}.pcap"))
    ));

    let now_epoch = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_micros() as i128)
        .unwrap_or(0);
    let offset = now_epoch - crate::gate::capture::qpc_us() as i128;
    let write = |name: String, bytes: &[u8]| -> Result<(), String> {
        let p = dir.join(&name);
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&p)
            .map_err(|e| format!("{name}: {e}"))?;
        std::io::Write::write_all(&mut f, bytes).map_err(|e| format!("{name}: {e}"))
    };
    write(format!("{base}.json"), o.as_bytes())?;
    write(
        format!("{base}.pcap"),
        &super::pcap::build(&packets, offset),
    )?;
    if !typed.is_empty() {
        write(format!("{base}.txt"), typed.as_bytes())?;
    }
    super::open_folder(&dir);
    Ok(format!(
        "saved {base}.json, .pcap{} to Downloads",
        if typed.is_empty() { "" } else { ", .txt" }
    ))
}
