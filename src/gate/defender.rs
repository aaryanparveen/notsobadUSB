//! A stick's files, scanned by Microsoft Defender without Windows ever mounting the stick.
//!
//! diskfs::extract streams each file's bytes (read-only SCSI READs, our own parser) into a
//! fresh folder only administrators and SYSTEM can open, under neutral names, each marked as
//! coming from the internet (Zone.Identifier, ZoneId=3). Defender scans the folder with
//! remediation off, so it only reports; a file real-time protection removes as it is written
//! counts as a detection too. The folder is deleted afterwards, whatever happened.
//!
//! Nothing here may read as "clean" unless Defender really scanned: AVDONE says whether the
//! scan ran (MpCmdRun finished with a result it could only give after scanning, and every
//! detection was tied to a file) and how many of the unit's files were copied whole; AVOK names
//! each file scanned whole with nothing found, and only after a scan that ran. MpCmdRun runs
//! with a time limit and is killed when the capture stops.

use super::capture::Out;
use super::diskfs::{self, Blocks, Entry, ExtractLimits, Found, Limits};
use super::msc::unit_name;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

/// Longest a Defender scan may take before it is killed and counted as not run.
pub const SCAN_TIMEOUT: Duration = Duration::from_secs(10 * 60);
/// Most of MpCmdRun's report kept (the rest is read and dropped).
const MAX_REPORT_BYTES: u64 = 64 << 20;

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

/// Whether MpCmdRun's result means it really scanned: `Ok(())`, or why not. Only two results
/// can: exit code 0 with "Scan finished" and no detection listed, or exit code 2 with "Scan
/// finished" and detections listed. Anything else (an error code, "Failed with hr", Defender
/// switched off or passive because another antivirus is active, a report this can't read) is
/// not a scan.
pub fn scan_verdict(code: Option<i32>, text: &str, hits: usize) -> Result<(), String> {
    let lower = text.to_ascii_lowercase();
    if let Some(l) = text
        .lines()
        .find(|l| l.to_ascii_lowercase().contains("failed with hr"))
    {
        return Err(format!("MpCmdRun failed: {}", l.trim()));
    }
    if !lower.contains("scan finished") {
        return Err(match code {
            Some(c) => format!("MpCmdRun ended (exit code {c}) without reporting a finished scan"),
            None => "MpCmdRun ended without an exit code".into(),
        });
    }
    match (code, hits) {
        (Some(0), 0) => Ok(()),
        (Some(2), n) if n > 0 => Ok(()),
        (Some(c), n) => Err(format!(
            "unexpected MpCmdRun result (exit code {c}, {n} detection(s) listed)"
        )),
        (None, _) => Err("MpCmdRun ended without an exit code".into()),
    }
}

/// [`scan_verdict`] for a report that may not have been read whole: a report cut short can
/// hide detections after the cut, so it never counts as a scan (its detections still do).
pub fn report_verdict(code: Option<i32>, text: &str, hits: usize, cut: bool) -> Result<(), String> {
    if cut {
        return Err("MpCmdRun's report was too large to read whole".into());
    }
    scan_verdict(code, text, hits)
}

/// How a bounded run of a program ended.
#[derive(Debug)]
pub enum Run {
    /// It exited by itself: its exit code, (at most `max_out` bytes of) its output, and whether
    /// that is less than all it printed (more than `max_out`, or the pipe never closed).
    Exited(Option<i32>, Vec<u8>, bool),
    /// It ran past the time limit and was killed.
    TimedOut,
    /// The stop flag was set (before it started, or while it ran; it was killed).
    Stopped,
    /// It could not be started.
    NotStarted(String),
}

/// Runs `cmd` (stdout captured, stdin and stderr closed) for at most `timeout`, polling `stop`;
/// it is killed when either ends it. Not started at all when `stop` is already set. At most
/// `max_out` bytes of its output are kept; the rest is read and dropped, and reported.
pub fn run_bounded(
    mut cmd: std::process::Command,
    timeout: Duration,
    stop: &AtomicBool,
    max_out: u64,
) -> Run {
    use std::process::Stdio;
    if stop.load(Ordering::Acquire) {
        return Run::Stopped;
    }
    let mut child = match cmd
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => return Run::NotStarted(e.to_string()),
    };
    // The output is read on its own thread (a full pipe would stall the program), capped.
    let (tx, rx) = std::sync::mpsc::channel::<(Vec<u8>, bool)>();
    if let Some(mut so) = child.stdout.take() {
        std::thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = so
                .by_ref()
                .take(max_out.saturating_add(1))
                .read_to_end(&mut buf);
            let mut cut = buf.len() as u64 > max_out;
            buf.truncate(max_out as usize);
            if std::io::copy(&mut so, &mut std::io::sink()).unwrap_or(0) > 0 {
                cut = true;
            }
            let _ = tx.send((buf, cut));
        });
    }
    let t0 = Instant::now();
    let kill = |child: &mut std::process::Child| {
        let _ = child.kill();
        let _ = child.wait();
    };
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Whatever is still in the pipe arrives promptly; a handle inherited by a
                // grandchild must not hold this up forever (and then nothing counts as read).
                let (out, cut) = rx
                    .recv_timeout(Duration::from_secs(5))
                    .unwrap_or((Vec::new(), true));
                return Run::Exited(status.code(), out, cut);
            }
            Ok(None) => {}
            Err(e) => {
                kill(&mut child);
                return Run::NotStarted(format!("lost track of it: {e}"));
            }
        }
        if stop.load(Ordering::Acquire) {
            kill(&mut child);
            return Run::Stopped;
        }
        if t0.elapsed() >= timeout {
            kill(&mut child);
            return Run::TimedOut;
        }
        std::thread::sleep(Duration::from_millis(100));
    }
}

/// Free bytes on the drive holding `p`, for this process.
fn free_bytes(p: &std::path::Path) -> Option<u64> {
    let w = crate::win::wide(&p.to_string_lossy());
    let mut avail = 0u64;
    let ok = unsafe {
        windows_sys::Win32::Storage::FileSystem::GetDiskFreeSpaceExW(
            w.as_ptr(),
            &mut avail,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
        )
    };
    (ok != 0).then_some(avail)
}

/// Where scans copy files to: `%ProgramData%\notsobadUSB-scan`, only SYSTEM and
/// Administrators may open it (from the known-folder API, never an environment variable).
fn scan_root() -> Result<PathBuf, String> {
    let d = crate::win::program_data().join("notsobadUSB-scan");
    crate::win::secure_dir(&d, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")?;
    Ok(d)
}

/// Scan folders a crashed capture left behind (a live scan takes minutes at most), here and in
/// the folder older builds used.
pub fn remove_stale_copies() {
    let roots = [
        crate::win::program_data().join("notsobadUSB-scan"),
        crate::win::program_data().join("notsobadUSB-sandbox"),
    ];
    for base in roots {
        for e in std::fs::read_dir(&base).into_iter().flatten().flatten() {
            let name = e.file_name().to_string_lossy().to_string();
            let old = e
                .metadata()
                .and_then(|m| m.modified())
                .ok()
                .and_then(|t| t.elapsed().ok())
                .is_some_and(|age| age.as_secs() > 1800);
            if old && (name.starts_with("scan-") || name.ends_with(".part")) {
                let p = e.path();
                let _ = std::fs::remove_dir_all(&p).or_else(|_| std::fs::remove_file(&p));
            }
        }
        // Gone once empty (remove_dir refuses a folder with anything in it).
        let _ = std::fs::remove_dir(&base);
    }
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

/// What AVDONE says about one unit's scan.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct Done {
    /// Files whose copy was started (as before: field 1).
    pub copied: usize,
    pub hits: usize,
    /// Every listed file was copied whole and the extraction walk was not cut short.
    pub complete: bool,
    /// Defender really scanned and every detection was tied to a file.
    pub ran: bool,
    /// Live (not deleted) files the extraction walk listed.
    pub listed: usize,
    /// Files copied whole (the only ones AVOK can name).
    pub whole: usize,
    /// Listed files whose copy never started (a limit, a stop, an unreadable chain).
    pub not_copied: usize,
    /// Why the scan did not run, or "" when it did.
    pub why: String,
}

impl Done {
    /// `AVDONE  unit  copied  hits  complete|partial  ran  listed  whole  not_copied  why`. The
    /// first four fields are what they always were.
    pub fn fields(&self, unit: u16) -> Vec<String> {
        vec![
            unit.to_string(),
            self.copied.to_string(),
            self.hits.to_string(),
            if self.complete { "complete" } else { "partial" }.into(),
            self.ran.to_string(),
            self.listed.to_string(),
            self.whole.to_string(),
            self.not_copied.to_string(),
            self.why.clone(),
        ]
    }
}

/// Extracts the unit's files and has Defender scan them. Lines: AV (one per detection, with
/// the stick's path), AVOK (each file scanned whole with nothing found, only when the scan ran),
/// AVDONE (see [`Done::fields`]), NOTE; AVSKIP (unit, why) instead when nothing was attempted.
pub fn scan_unit(d: &mut dyn Blocks, unit: u16, out: &Out, stop: &AtomicBool) {
    scan_files(d, unit, out, stop, None)
}

/// The same for the files you selected only: `only` holds (volume, path) pairs. Their results
/// arrive as AV/AVOK lines; the unit's own AVDONE is left as it was (AVSEL says it's done).
pub fn scan_files(
    d: &mut dyn Blocks,
    unit: u16,
    out: &Out,
    stop: &AtomicBool,
    only: Option<&std::collections::HashSet<(usize, String, bool)>>,
) {
    let name = unit_name(unit);
    let skip = |why: &str| out.fields("AVSKIP", &[unit.to_string(), why.to_string()]);
    if stop.load(Ordering::Acquire) {
        skip("stopped before the scan");
        return;
    }
    // From the known-folder API, never an environment variable (this runs elevated).
    let mpcmd = crate::win::program_files().join(r"Windows Defender\MpCmdRun.exe");
    if !mpcmd.is_file() {
        out.fields(
            "NOTE",
            &[format!(
                "{name}: Defender scan skipped: MpCmdRun.exe not found"
            )],
        );
        skip("MpCmdRun.exe not found");
        return;
    }
    // A new folder under the admin-only scan folder, created with SYSTEM and Administrators
    // as its only entries from the start; an existing name is refused (CSPRNG name).
    let dir = match scan_root().and_then(|base| {
        let d = base.join(format!("scan-{}", random_hex()));
        if d.exists() {
            return Err("scan folder name taken".into());
        }
        crate::win::secure_dir(&d, "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)").map(|_| d)
    }) {
        Ok(d) => d,
        Err(e) => {
            out.fields("NOTE", &[format!("{name}: Defender scan skipped: {e}")]);
            skip(&format!("no folder to copy its files into ({e})"));
            return;
        }
    };
    let ds = dir.to_string_lossy().to_string();
    out.line(
        "STATUS",
        &format!("{name}: copying its files out for Microsoft Defender (read-only)"),
    );

    // (copy, path on the stick, volume, whole file copied)
    let mut written: Vec<(PathBuf, String, usize, bool)> = Vec::new();
    let mut blocked: Vec<(String, usize)> = Vec::new();
    // (path on the stick, volume, its declared size, file, copy, bytes so far)
    let mut open: Option<(String, usize, u64, std::fs::File, PathBuf, u64)> = None;
    let mut notes: Vec<String> = Vec::new();
    let mut listed = 0usize;
    // A file skipped because the capture was stopping: the walk goes on, but not the copies.
    let stop_seen = std::cell::Cell::new(false);
    {
        let limits = Limits::default();
        // You asked for it: files are copied whole, as many as there are. The one bound is the
        // system drive the copies go to: they stop while it still has room (8 GiB or a tenth
        // of what was free, whichever is more), and the result says so.
        let room = free_bytes(&dir)
            .map(|f| f.saturating_sub((8u64 << 30).max(f / 10)))
            .unwrap_or(1 << 30);
        let x = ExtractLimits {
            max_file_bytes: u64::MAX,
            max_total_bytes: room,
            max_files: usize::MAX,
            max_read_bytes: u64::MAX / 4,
        };
        let mut want = |e: &Entry| {
            if e.dir {
                return false;
            }
            if only.is_some_and(|o| !o.contains(&(e.volume, e.path.clone(), e.deleted))) {
                return false;
            }
            if stop.load(Ordering::Acquire) {
                stop_seen.set(true);
                return false;
            }
            true
        };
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
        let mut emit = |f: Found| match f {
            Found::Incomplete(r) => notes.push(r),
            Found::Entry(e)
                if !e.dir
                    && match only {
                        Some(o) => o.contains(&(e.volume, e.path.clone(), e.deleted)),
                        None => !e.deleted,
                    } =>
            {
                listed += 1
            }
            _ => {}
        };
        let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            diskfs::extract(d, &limits, &x, &mut want, &mut sink, &mut emit)
        }));
        if r.is_err() {
            notes.push("the parser stopped on malformed data".into());
        }
    }
    let stopped = stop_seen.get() || stop.load(Ordering::Acquire);
    if stopped {
        notes.push("stopped before every file was copied".into());
    }
    let started = written.len() + blocked.len();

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
    // Whether Defender really scanned, and why not.
    let mut why = String::new();
    let mut scan_ran = false;
    // A detection we can't tie to a copied file means we don't know what is clean.
    let mut unmatched = false;
    if written.is_empty() {
        why = if listed == 0 && started == 0 {
            "no files to scan".into()
        } else {
            "no file could be copied out to scan".into()
        };
    } else if stopped {
        why = "stopped before the scan".into();
    } else {
        out.line(
            "STATUS",
            &format!("{name}: Defender is scanning {} file(s)", written.len()),
        );
        let mut cmd = crate::win::privileged_command(&mpcmd);
        cmd.args([
            "-Scan",
            "-ScanType",
            "3",
            "-File",
            &ds,
            "-DisableRemediation",
        ]);
        match run_bounded(cmd, SCAN_TIMEOUT, stop, MAX_REPORT_BYTES) {
            Run::Exited(code, stdout, cut) => {
                let text = String::from_utf8_lossy(&stdout);
                let found = parse_report(&text);
                match report_verdict(code, &text, found.len(), cut) {
                    Ok(()) => scan_ran = true,
                    Err(e) => why = e,
                }
                for h in found {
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
                if scan_ran && unmatched {
                    why = "a detection could not be tied to a file".into();
                }
            }
            Run::TimedOut => {
                why = format!(
                    "MpCmdRun did not finish within {} minutes and was stopped",
                    SCAN_TIMEOUT.as_secs() / 60
                )
            }
            Run::Stopped => why = "stopped during the scan".into(),
            Run::NotStarted(e) => why = format!("MpCmdRun did not start: {e}"),
        }
    }
    let ran = scan_ran && !unmatched;
    for (vol, orig, threat) in &hits {
        out.fields(
            "AV",
            &[
                unit.to_string(),
                vol.to_string(),
                orig.clone(),
                threat.clone(),
            ],
        );
    }
    // Scanned whole and clean: the only files the app may call clean.
    if ran {
        for (_, orig, vol, whole) in &written {
            if *whole && !hits.iter().any(|(v, o, _)| v == vol && o == orig) {
                out.fields("AVOK", &[unit.to_string(), vol.to_string(), orig.clone()]);
            }
        }
    }
    for n in &notes {
        out.fields(
            "NOTE",
            &[format!(
                "{name}: Defender scan: not every file was scanned: {n}"
            )],
        );
    }
    if !why.is_empty() {
        out.fields(
            "NOTE",
            &[format!("{name}: Defender did not scan this unit: {why}")],
        );
    }
    let whole = written.iter().filter(|w| w.3).count();
    // Copied, but only up to the size limit (or short).
    let cut = written.len() - whole;
    let not_copied = listed.saturating_sub(started);
    let done = Done {
        copied: started,
        hits: hits.len(),
        complete: notes.is_empty() && not_copied == 0 && cut == 0,
        ran,
        listed,
        whole,
        not_copied,
        why,
    };
    if only.is_some() {
        out.fields(
            "AVSEL",
            &[
                unit.to_string(),
                done.listed.to_string(),
                done.hits.to_string(),
                done.ran.to_string(),
            ],
        );
    } else {
        out.fields("AVDONE", &done.fields(unit));
    }
    // Whatever happened, the copies go. Defender may still hold a file for a moment.
    for _ in 0..10 {
        if std::fs::remove_dir_all(&dir).is_ok() || !dir.exists() {
            break;
        }
        std::thread::sleep(Duration::from_millis(300));
    }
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
        assert_eq!(scan_verdict(Some(2), text, h.len()), Ok(()));
    }

    #[test]
    fn only_a_finished_scan_counts() {
        let clean = "Scan starting...\r\nScan finished.\r\nScanning C:\\x found no threats.\r\n";
        assert_eq!(scan_verdict(Some(0), clean, 0), Ok(()));
        // Defender off because another antivirus is active, or its service is not running.
        let off = "CmdTool: Failed with hr = 0x800106BA. Check C:\\Windows\\Temp\\MpCmdRun.log for more information\r\n";
        for code in [Some(0), Some(2), Some(-2147024894), None] {
            assert!(scan_verdict(code, off, 0).is_err(), "{code:?}");
        }
        // A finished scan with an error code, or detections without the code for them.
        assert!(scan_verdict(Some(1), clean, 0).is_err());
        assert!(scan_verdict(Some(2), clean, 0).is_err());
        assert!(scan_verdict(Some(0), clean, 1).is_err());
        // Nothing printed (killed, or a report in a form this can't read).
        assert!(scan_verdict(Some(0), "", 0).is_err());
        assert!(scan_verdict(None, clean, 0).is_err());
    }

    /// A report longer than what is kept: a detection past the cut must not leave the files
    /// it names looking clean.
    #[test]
    fn a_report_cut_short_is_not_a_scan() {
        let mut text = String::from(
            "Scan starting...\r\nScan finished.\r\nScanning C:\\scan-ab found 1 threats.\r\n",
        );
        // Padding Defender could print (one long line per resource, say), then the threat.
        while text.len() < 64 * 1024 {
            text.push_str("    file                : C:\\scan-ab\\f00001.txt (padding)\r\n");
        }
        text.push_str("Threat                  : Trojan:Win32/Late\r\n    file                : C:\\scan-ab\\f00002.exe\r\n");
        let cap = 32 * 1024;
        let kept = &text[..cap];
        // What was kept parses as a finished scan with nothing found...
        assert!(parse_report(kept).is_empty());
        assert_eq!(scan_verdict(Some(0), kept, 0), Ok(()));
        // ...but cut short, it is not a scan.
        assert!(report_verdict(Some(0), kept, 0, true).is_err());
        assert!(report_verdict(Some(2), kept, 0, true).is_err());
        // Read whole, the late threat is there.
        assert_eq!(parse_report(&text).len(), 1);
        assert_eq!(report_verdict(Some(2), &text, 1, false), Ok(()));
    }

    #[test]
    fn output_past_the_cap_is_reported_as_cut() {
        let stop = AtomicBool::new(false);
        // A directory listing (well over 64 bytes), 64 bytes kept.
        let etc = crate::win::system32().join("drivers").join("etc");
        let dir = format!("dir {}", etc.display());
        match run_bounded(cmd(&["/c", &dir]), Duration::from_secs(30), &stop, 64) {
            Run::Exited(_, out, cut) => {
                assert_eq!(out.len(), 64);
                assert!(cut);
            }
            other => panic!("{other:?}"),
        }
        match run_bounded(
            cmd(&["/c", "echo", "hi"]),
            Duration::from_secs(30),
            &stop,
            64,
        ) {
            Run::Exited(Some(0), out, cut) => {
                assert!(!cut, "{out:?}");
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn neutral_names_keep_only_a_safe_extension() {
        assert_eq!(neutral_name(1, r"\a\invoice.pdf.exe"), "f00001.exe");
        assert_eq!(neutral_name(2, r"\noext"), "f00002");
        assert_eq!(neutral_name(3, "\\x.\u{202E}gpj.scr"), "f00003.scr");
        assert_eq!(neutral_name(4, r"\..\..\evil.VBS"), "f00004.vbs");
    }

    #[test]
    fn avdone_keeps_its_first_fields_and_says_whether_it_ran() {
        let d = Done {
            copied: 3,
            hits: 1,
            complete: false,
            ran: false,
            listed: 5,
            whole: 2,
            not_copied: 2,
            why: "MpCmdRun.exe not found".into(),
        };
        assert_eq!(
            d.fields(0x0102).join("\t"),
            "258\t3\t1\tpartial\tfalse\t5\t2\t2\tMpCmdRun.exe not found"
        );
    }

    fn cmd(args: &[&str]) -> std::process::Command {
        let mut c = crate::win::privileged_command(&crate::win::system32().join("cmd.exe"));
        c.args(args);
        c
    }

    #[test]
    fn a_run_past_its_time_is_killed() {
        let stop = AtomicBool::new(false);
        let t0 = Instant::now();
        // About 20 s of pings; allowed 1 s.
        let r = run_bounded(
            cmd(&["/c", "ping", "-n", "20", "127.0.0.1"]),
            Duration::from_secs(1),
            &stop,
            MAX_REPORT_BYTES,
        );
        assert!(matches!(r, Run::TimedOut), "{r:?}");
        assert!(t0.elapsed() < Duration::from_secs(10));
        // A quick one finishes with its output.
        match run_bounded(
            cmd(&["/c", "echo", "Scan finished."]),
            Duration::from_secs(30),
            &stop,
            MAX_REPORT_BYTES,
        ) {
            Run::Exited(Some(0), out, false) => {
                assert!(String::from_utf8_lossy(&out).contains("Scan finished."))
            }
            other => panic!("{other:?}"),
        }
    }

    #[test]
    fn a_stop_kills_the_run_or_keeps_it_from_starting() {
        let stop = AtomicBool::new(true);
        assert!(matches!(
            run_bounded(
                cmd(&["/c", "echo", "x"]),
                Duration::from_secs(30),
                &stop,
                MAX_REPORT_BYTES
            ),
            Run::Stopped
        ));
        let stop = std::sync::Arc::new(AtomicBool::new(false));
        let s2 = stop.clone();
        let t = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(500));
            s2.store(true, Ordering::Release);
        });
        let t0 = Instant::now();
        let r = run_bounded(
            cmd(&["/c", "ping", "-n", "20", "127.0.0.1"]),
            Duration::from_secs(60),
            &stop,
            MAX_REPORT_BYTES,
        );
        t.join().unwrap();
        assert!(matches!(r, Run::Stopped), "{r:?}");
        assert!(t0.elapsed() < Duration::from_secs(10));
    }
}
