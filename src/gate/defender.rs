//! A stick's files, scanned by Microsoft Defender without Windows ever mounting the stick.
//!
//! diskfs::extract streams each file's bytes (read-only SCSI READs, our own parser) into a
//! fresh folder only administrators and SYSTEM can open, under neutral names, each marked as
//! coming from the internet (Zone.Identifier, ZoneId=3). Defender scans the folder with
//! remediation off, so it only reports; a file real-time protection removes as it is written
//! counts as a detection too. The folder is deleted afterwards, whatever happened.

use super::capture::Out;
use super::diskfs::{self, Blocks, Entry, ExtractLimits, Found, Limits};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};

/// One detection: the file as the stick names it, and what Defender called it.
#[derive(Debug, PartialEq, Eq)]
pub struct Hit {
    pub file: PathBuf,
    pub threat: String,
}

/// Reads MpCmdRun's report: "Threat : <name>" followed by "file : <path>" resources.
pub fn parse_report(text: &str) -> Vec<Hit> {
    let mut hits = Vec::new();
    let mut threat: Option<String> = None;
    for line in text.lines() {
        let Some((k, v)) = line.split_once(':').map(|(k, v)| (k.trim(), v.trim())) else {
            continue;
        };
        // The path itself contains a colon (C:\...), so split on the first ':' after the key.
        let v_full = line.split_once(" : ").map(|(_, v)| v.trim()).unwrap_or(v);
        match k.to_ascii_lowercase().as_str() {
            "threat" => threat = Some(v.to_string()),
            "file" => {
                if let Some(t) = &threat {
                    hits.push(Hit {
                        file: PathBuf::from(v_full),
                        threat: t.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    hits
}

fn random_hex() -> String {
    use windows_sys::Win32::Security::Cryptography::{
        BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom,
    };
    let mut b = [0u8; 8];
    unsafe {
        BCryptGenRandom(
            std::ptr::null_mut(),
            b.as_mut_ptr(),
            8,
            BCRYPT_USE_SYSTEM_PREFERRED_RNG,
        )
    };
    b.iter().map(|x| format!("{x:02x}")).collect()
}

fn hidden(cmd: &str, args: &[&str]) -> Option<std::process::Output> {
    // Clean environment: nothing of the desktop user's reaches an elevated child.
    crate::win::privileged_command(Path::new(cmd))
        .args(args)
        .stdin(std::process::Stdio::null())
        .output()
        .ok()
}

/// A neutral file name that keeps the extension (Defender looks at it for scripts).
fn neutral_name(n: usize, original: &str) -> String {
    let base = original.rsplit('\\').next().unwrap_or(original);
    let ext: String = base
        .rsplit_once('.')
        .map(|(_, e)| e)
        .unwrap_or("")
        .chars()
        .filter(|c| c.is_ascii_alphanumeric())
        .take(8)
        .collect();
    if ext.is_empty() {
        format!("f{n:05}")
    } else {
        format!("f{n:05}.{}", ext.to_ascii_lowercase())
    }
}

/// Extracts the unit's files and has Defender scan them. Lines: AV (one per detection, with
/// the stick's path), AVDONE (files scanned, detections, summary), NOTE.
pub fn scan_unit(d: &mut dyn Blocks, lun: u8, out: &Out, stop: &AtomicBool) {
    // From the known-folder API, never an environment variable (this runs elevated).
    let mpcmd = crate::win::program_files().join(r"Windows Defender\MpCmdRun.exe");
    if !mpcmd.is_file() {
        out.fields(
            "NOTE",
            &[format!(
                "unit {lun}: Defender scan skipped: MpCmdRun.exe not found"
            )],
        );
        return;
    }
    // A new folder under the admin-owned sandbox folder, created with SYSTEM and Administrators
    // as its only entries from the start; an existing name is refused (CSPRNG name).
    let dir = match super::sandbox::secure_dir().and_then(|base| {
        let d = base.join(format!("scan-{}", random_hex()));
        if d.exists() {
            return Err("scan folder name taken".into());
        }
        crate::win::secure_dir(&d, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").map(|_| d)
    }) {
        Ok(d) => d,
        Err(e) => {
            out.fields("NOTE", &[format!("unit {lun}: Defender scan skipped: {e}")]);
            return;
        }
    };
    let ds = dir.to_string_lossy().to_string();
    out.line(
        "STATUS",
        &format!("unit {lun}: copying its files out for Microsoft Defender (read-only)"),
    );

    // (copy, path on the stick, volume, whole file copied)
    let mut written: Vec<(PathBuf, String, usize, bool)> = Vec::new();
    let mut blocked: Vec<(String, usize)> = Vec::new();
    // (path on the stick, volume, its declared size, file, copy, bytes so far)
    let mut open: Option<(String, usize, u64, std::fs::File, PathBuf, u64)> = None;
    let mut notes: Vec<String> = Vec::new();
    {
        let limits = Limits::default();
        let x = ExtractLimits {
            max_total_bytes: 256 << 20,
            ..ExtractLimits::default()
        };
        let mut want = |e: &Entry| !e.dir && !stop.load(Ordering::Acquire);
        let mut sink = |e: &Entry, chunk: &[u8], last: bool| {
            if open
                .as_ref()
                .is_none_or(|(p, v, ..)| p != &e.path || *v != e.volume)
            {
                let n = written.len() + blocked.len();
                let path = dir.join(neutral_name(n, &e.path));
                match std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .open(&path)
                {
                    Ok(f) => open = Some((e.path.clone(), e.volume, e.size, f, path, 0)),
                    Err(_) => {
                        blocked.push((e.path.clone(), e.volume));
                        open = None;
                    }
                }
            }
            let mut failed = false;
            if let Some((_, _, _, f, _, n)) = open.as_mut() {
                failed = f.write_all(chunk).is_err();
                *n += chunk.len() as u64;
            }
            if failed || last {
                if let Some((orig, vol, size, f, path, n)) = open.take() {
                    drop(f);
                    if failed {
                        // Real-time protection refused or removed it while it was written.
                        blocked.push((orig, vol));
                    } else {
                        let mut zone = path.as_os_str().to_owned();
                        zone.push(":Zone.Identifier");
                        let _ = std::fs::write(&zone, b"[ZoneTransfer]\r\nZoneId=3\r\n");
                        // Cut at the size limit (or short): scanned, but not all of it.
                        written.push((path, orig, vol, n >= size));
                    }
                }
            }
        };
        let mut emit = |f: Found| {
            if let Found::Incomplete(r) = f {
                notes.push(r);
            }
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            diskfs::extract(d, &limits, &x, &mut want, &mut sink, &mut emit)
        }));
        if r.is_err() {
            notes.push("the parser stopped on malformed data".into());
        }
    }

    // Removed by real-time protection between writing and scanning: a detection as well.
    let mut hits: Vec<(usize, String, String)> = Vec::new();
    for (orig, vol) in &blocked {
        hits.push((*vol, orig.clone(), "blocked by real-time protection".into()));
    }
    written.retain(|(p, orig, vol, _)| {
        if p.exists() {
            true
        } else {
            hits.push((*vol, orig.clone(), "removed by real-time protection".into()));
            false
        }
    });
    let mut summary = String::new();
    // Only a scan that really ran (exit 0: nothing found, 2: threats found) clears a file.
    let mut scan_ran = false;
    // A detection we can't tie to a copied file means we don't know what is clean.
    let mut unmatched = false;
    if !written.is_empty() {
        out.line(
            "STATUS",
            &format!("unit {lun}: Defender is scanning {} file(s)", written.len()),
        );
        match hidden(
            &mpcmd.to_string_lossy(),
            &[
                "-Scan",
                "-ScanType",
                "3",
                "-File",
                &ds,
                "-DisableRemediation",
            ],
        ) {
            Some(o) => {
                scan_ran = matches!(o.status.code(), Some(0) | Some(2));
                let text = String::from_utf8_lossy(&o.stdout);
                for h in parse_report(&text) {
                    // Inside an archive Defender reports "copy->member": the copy is what matched.
                    let reported = h.file.to_string_lossy().to_string();
                    let (base, member) = match reported.split_once("->") {
                        Some((b, m)) => (b.to_string(), Some(m.to_string())),
                        None => (reported.clone(), None),
                    };
                    match written
                        .iter()
                        .find(|(p, ..)| p.eq_ignore_ascii_case_path(Path::new(&base)))
                    {
                        Some((_, o, v, _)) => {
                            let threat = match &member {
                                Some(m) => format!("{} (inside: {m})", h.threat),
                                None => h.threat,
                            };
                            hits.push((*v, o.clone(), threat));
                        }
                        None => {
                            unmatched = true;
                            hits.push((usize::MAX, reported, h.threat));
                        }
                    }
                }
                summary = text
                    .lines()
                    .find(|l| l.contains("found") && l.contains("threat"))
                    .map(|l| l.trim().to_string())
                    .unwrap_or_default();
            }
            None => summary = "MpCmdRun did not run".into(),
        }
    }
    for (vol, orig, threat) in &hits {
        out.fields(
            "AV",
            &[
                lun.to_string(),
                vol.to_string(),
                orig.clone(),
                threat.clone(),
            ],
        );
    }
    // Scanned whole and clean: the only files the app may call clean.
    if scan_ran && !unmatched {
        for (_, orig, vol, whole) in &written {
            if *whole && !hits.iter().any(|(v, o, _)| v == vol && o == orig) {
                out.fields("AVOK", &[lun.to_string(), vol.to_string(), orig.clone()]);
            }
        }
    }
    for n in &notes {
        out.fields(
            "NOTE",
            &[format!(
                "unit {lun}: Defender scan: not every file was scanned: {n}"
            )],
        );
    }
    out.fields(
        "AVDONE",
        &[
            lun.to_string(),
            (written.len() + blocked.len()).to_string(),
            hits.len().to_string(),
            if notes.is_empty() {
                "complete".into()
            } else {
                "partial".into()
            },
        ],
    );
    // Whatever happened, the copies go. Defender may still hold a file for a moment.
    for _ in 0..10 {
        if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
            break;
        }
        std::thread::sleep(std::time::Duration::from_millis(300));
    }
    let _ = summary;
}

trait PathEq {
    fn eq_ignore_ascii_case_path(&self, other: &Path) -> bool;
}

impl PathEq for PathBuf {
    fn eq_ignore_ascii_case_path(&self, other: &Path) -> bool {
        self.to_string_lossy()
            .eq_ignore_ascii_case(&other.to_string_lossy())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_mpcmdrun_report() {
        let text = "Scan starting...\r\nScan finished.\r\nScanning C:\\ProgramData\\notsobadUSB\\scan-ab found 2 threats.\r\n\r\n\
<===========================LIST OF DETECTED THREATS==========================>\r\n\
----------------------------- Threat information ------------------------------\r\n\
Threat                  : Virus:DOS/EICAR_Test_File\r\n\
Resources               : 2 total\r\n\
    file                : C:\\ProgramData\\notsobadUSB\\scan-ab\\f00001.com\r\n\
    file                : C:\\ProgramData\\notsobadUSB\\scan-ab\\f00002.txt\r\n\
-------------------------------------------------------------------------------\r\n";
        let h = parse_report(text);
        assert_eq!(h.len(), 2);
        assert_eq!(h[0].threat, "Virus:DOS/EICAR_Test_File");
        assert_eq!(
            h[1].file,
            PathBuf::from(r"C:\ProgramData\notsobadUSB\scan-ab\f00002.txt")
        );
        assert!(parse_report("Scan finished.\r\nfound no threats").is_empty());
        // A member of an archive.
        let z = "Threat                  : Trojan:Win32/Test\r\n    file                : C:\\scan-ab\\f00003.zip->bad.exe\r\n";
        assert_eq!(
            parse_report(z)[0].file,
            PathBuf::from(r"C:\scan-ab\f00003.zip->bad.exe")
        );
    }

    #[test]
    fn neutral_names_keep_only_a_safe_extension() {
        assert_eq!(neutral_name(1, r"\a\invoice.pdf.exe"), "f00001.exe");
        assert_eq!(neutral_name(2, r"\noext"), "f00002");
        assert_eq!(neutral_name(3, "\\x.\u{202E}gpj.scr"), "f00003.scr");
        assert_eq!(neutral_name(4, r"\..\..\evil.VBS"), "f00004.vbs");
    }
}
