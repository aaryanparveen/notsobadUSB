//! Report export: one device's verdict, what a capture or the sandbox saw, its packets as a
//! Wireshark file and what it typed, saved together where you choose. Only what you export
//! stays.

use super::App;
use super::state::Packet;
use crate::win::json_str as j;

/// The name Save As starts with.
pub fn default_name(app: &App, id: &str) -> String {
    let vidpid = app
        .model
        .device(id)
        .and_then(|d| d.report.as_deref())
        .and_then(|r| r.vid.zip(r.pid))
        .map(|(v, p)| format!("{v:04x}-{p:04x}"))
        .unwrap_or_else(|| "device".into());
    let stamp = crate::win::local_timestamp().replace([':', '.', ' '], "-");
    format!("notsobadusb-{vidpid}-{stamp}.json")
}

/// Writes the report to `path` (as .json), with `.pcap` and `.txt` of the same name beside
/// it. Returns what was written, or why not.
pub fn export(app: &App, id: &str, path: &std::path::Path) -> Result<String, String> {
    let dev = app.model.device(id).ok_or("no such device")?;
    let rep = dev.report.as_deref();
    let json = path.with_extension("json");
    let base = json
        .file_stem()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| "report".into());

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
                    "{{\"unit\": {}, \"interface\": {}, \"lun\": {}, \"vendor\": {}, \"product\": {}, \"revision\": {}, \"blocks\": {}, \"block_size\": {}, \"scsi_type\": {}, \"error\": {}}}",
                    d.unit, d.unit >> 8, d.unit & 0xFF, j(&d.vendor), j(&d.product), j(&d.revision), d.blocks, d.block_size, d.device_type, j(&d.error)
                )
            })
            .collect();
        kv("disks", format!("[{}]", disks.join(", ")));
        let vols: Vec<String> = c
            .volumes
            .iter()
            .map(|v| {
                format!(
                    "{{\"unit\": {}, \"index\": {}, \"scheme\": {}, \"type\": {}, \"fs\": {}, \"label\": {}, \"sectors\": {}, \"hidden\": {}}}",
                    v.unit, v.index, j(&v.scheme), j(&v.part_type), j(&v.fs), j(&v.label), v.sectors, v.hidden
                )
            })
            .collect();
        kv("volumes", format!("[{}]", vols.join(", ")));
        let files: Vec<String> = c
            .files
            .iter()
            .map(|f| {
                format!(
                    "{{\"unit\": {}, \"volume\": {}, \"path\": {}, \"dir\": {}, \"deleted\": {}, \"size\": {}, \"hidden\": {}, \"modified\": {}, \"flags\": [{}]}}",
                    f.unit,
                    f.volume,
                    j(&f.path),
                    f.dir,
                    f.deleted,
                    f.size,
                    f.hidden,
                    j(&f.modified),
                    f.flags.iter().map(|x| j(x)).collect::<Vec<_>>().join(", ")
                )
            })
            .collect();
        kv("files", format!("[{}]", files.join(",\n    ")));
        kv("files_not_kept", c.files_dropped.to_string());
        kv("parts_not_kept", c.not_kept.to_string());
        kv("lines_not_taken", c.lines_dropped.to_string());
        kv("packets_not_kept", c.pkts_dropped.to_string());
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
        // Per unit: whether Defender really scanned, and what can be said.
        let units: Vec<String> = c
            .av_units()
            .iter()
            .map(|(u, v)| {
                let d = c.av_done.get(u).cloned().unwrap_or_default();
                format!(
                    "{{\"unit\": {u}, \"result\": {}, \"avdone\": {}, \"ran\": {}, \"complete\": {}, \"listed\": {}, \"copied_whole\": {}, \"not_copied\": {}, \"why_not\": {}}}",
                    j(&v.text(*u)),
                    c.av_done.contains_key(u),
                    d.ran,
                    d.complete,
                    d.listed,
                    d.whole,
                    d.not_copied,
                    j(c.av_skip.get(u).map(String::as_str).unwrap_or(&d.why))
                )
            })
            .collect();
        kv(
            "defender",
            format!(
                "{{\"asked\": {}, \"units\": [{}], \"detections_not_kept\": {}, \"detections\": [{}]}}",
                c.av_asked(),
                units.join(", "),
                c.av_dropped,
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
    // Through the checked writer: no link is followed. The .json is the name you chose (Save
    // As asked before overwriting it); the .pcap and .txt beside it never replace anything.
    let dir = super::safewrite::Dir::open(json.parent().unwrap_or(std::path::Path::new(".")))?;
    let pcap = format!("{base}.pcap");
    super::safewrite::write_whole(&dir, &pcap, &super::pcap::build(&packets, offset), false)?;
    if !typed.is_empty() {
        super::safewrite::write_whole(&dir, &format!("{base}.txt"), typed.as_bytes(), false)?;
    }
    super::safewrite::write_whole(&dir, &format!("{base}.json"), o.as_bytes(), true)?;
    Ok(format!(
        "saved {}, .pcap{}",
        json.display(),
        if typed.is_empty() { "" } else { ", .txt" }
    ))
}
