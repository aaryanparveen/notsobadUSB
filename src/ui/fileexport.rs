//! Files copied off a stick to where you chose. The capture helper reads each one (read-only)
//! and streams it as CONTENT lines; they are written here as they arrive, straight from the
//! reader thread (never through the bounded UI queue), into "<name>.partial" until the whole
//! file is there. No size limit.

use std::io::Write;
use std::path::PathBuf;
use std::sync::Mutex;

use super::safewrite::{Dir, NewFile, Renamed, numbered};

/// Where one export goes.
pub struct Target {
    /// The folder you chose (or the folder of the file you chose).
    pub root: PathBuf,
    /// Subfolders under it, made as needed.
    pub dirs: Vec<String>,
    /// Its name.
    pub name: String,
    /// You chose to overwrite that name (Save As asked); otherwise a taken name gets a number.
    pub replace: bool,
}

impl Target {
    fn shown(&self) -> PathBuf {
        let mut p = self.root.clone();
        p.extend(&self.dirs);
        p.join(&self.name)
    }
}

struct Open {
    dir: Dir,
    file: NewFile,
    part: String,
}

struct Job {
    id: String,
    device: String,
    target: Target,
    /// Opened (and checked) when its first bytes arrive.
    open: Option<Open>,
    written: u64,
    size: u64,
    /// Where it ended up (or its partial file), once known.
    at: PathBuf,
    /// None while it runs.
    outcome: Option<Result<(), String>>,
}

static JOBS: Mutex<Vec<Job>> = Mutex::new(Vec::new());

/// 16 hex digits nobody can guess ahead (a per-process random key over a counter).
pub fn new_id() -> String {
    use std::hash::BuildHasher;
    use std::sync::atomic::{AtomicU64, Ordering};
    static N: AtomicU64 = AtomicU64::new(0);
    static KEY: std::sync::OnceLock<std::collections::hash_map::RandomState> =
        std::sync::OnceLock::new();
    let k = KEY.get_or_init(Default::default);
    format!("{:016x}", k.hash_one(N.fetch_add(1, Ordering::Relaxed)))
}

/// Registers an export; the caller then asks the helper for it.
pub fn start(id: &str, device: &str, target: Target) {
    let at = target.shown();
    if let Ok(mut j) = JOBS.lock() {
        j.push(Job {
            id: id.into(),
            device: device.into(),
            target,
            open: None,
            written: 0,
            size: 0,
            at,
            outcome: None,
        });
    }
}

/// The helper never got the request.
pub fn abandon(id: &str, why: &str) {
    if let Ok(mut j) = JOBS.lock() {
        if let Some(job) = j.iter_mut().find(|x| x.id == id) {
            job.outcome = Some(Err(why.into()));
        }
    }
}

fn unhex(hex: &str) -> Option<Vec<u8>> {
    if hex.len() % 2 != 0 {
        return None;
    }
    (0..hex.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(hex.get(i..i + 2)?, 16).ok())
        .collect()
}

/// The checked folder and a new "<name>.partial" in it.
fn open(t: &Target) -> Result<Open, String> {
    let mut dir = Dir::open(&t.root)?;
    for d in &t.dirs {
        dir = dir.sub(d)?;
    }
    let mut part = format!("{}.partial", t.name);
    let mut n = 2;
    let file = loop {
        match dir.create(&part) {
            Ok(f) => break f,
            Err(e) if n > 10_000 => return Err(e),
            Err(_) => {
                part = format!("{}.partial", numbered(&t.name, n));
                n += 1;
            }
        }
    };
    Ok(Open { dir, file, part })
}

fn finish(job: &mut Job, r: Result<(), String>) {
    let Some(o) = job.open.take() else {
        job.outcome = Some(r);
        return;
    };
    let _ = o.file.file.sync_all();
    job.at = {
        let mut p = job.target.root.clone();
        p.extend(&job.target.dirs);
        p.join(&o.part)
    };
    job.outcome = Some(match r {
        // Whole: it takes its name (a taken one gets a number unless you chose to replace it).
        Ok(()) => {
            let mut name = job.target.name.clone();
            let mut n = 2;
            loop {
                match o.file.rename(&o.dir, &name, job.target.replace) {
                    Ok(Renamed::Done) => {
                        job.at = job.at.with_file_name(&name);
                        break Ok(());
                    }
                    Ok(Renamed::Taken) if n <= 10_000 => {
                        name = numbered(&job.target.name, n);
                        n += 1;
                    }
                    Ok(Renamed::Taken) => break Err("every numbered name is taken".into()),
                    Err(e) => break Err(e),
                }
            }
        }
        // Short: what arrived stays as .partial.
        Err(e) => Err(e),
    });
}

/// A CONTENT or CONTENTEND line from `device`'s helper. True if it belonged to an export (it
/// is then done with); false for anything else (a preview's lines go on to the UI).
pub fn take(device: &str, kind: &str, text: &str) -> bool {
    let mut f = text.split('\t');
    let Some(id) = f.next() else {
        return false;
    };
    let Ok(mut jobs) = JOBS.lock() else {
        return false;
    };
    let Some(job) = jobs.iter_mut().find(|j| j.id == id && j.device == device) else {
        return false;
    };
    if job.outcome.is_some() {
        return true;
    }
    match kind {
        "CONTENT" => {
            if job.open.is_none() {
                match open(&job.target) {
                    Ok(o) => job.open = Some(o),
                    Err(e) => {
                        finish(job, Err(e));
                        return true;
                    }
                }
            }
            let off = f.next().and_then(|x| x.parse::<u64>().ok());
            let bytes = f.next().and_then(unhex);
            let r = match (off, bytes, job.open.as_mut()) {
                (Some(o), Some(b), Some(op)) if o == job.written => op
                    .file
                    .file
                    .write_all(&b)
                    .map(|_| job.written += b.len() as u64)
                    .map_err(|e| format!("{}: {e}", op.part)),
                (Some(_), Some(_), Some(_)) => Err("parts arrived out of order".into()),
                _ => Err("a part could not be read".into()),
            };
            if let Err(e) = r {
                finish(job, Err(e));
            }
        }
        _ => {
            let size = f.next().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
            let sent = f.next().and_then(|x| x.parse::<u64>().ok()).unwrap_or(0);
            let status = super::state::clean_text(f.next().unwrap_or(""), 300);
            job.size = size;
            // An empty file has no CONTENT line: it is opened here.
            if job.open.is_none() && status == "ok" && size == 0 {
                match open(&job.target) {
                    Ok(o) => job.open = Some(o),
                    Err(e) => {
                        finish(job, Err(e));
                        return true;
                    }
                }
            }
            let r = if status == "ok" && sent == job.written && job.written == size {
                Ok(())
            } else if status == "ok" {
                Err(format!("{} of {} bytes arrived", job.written, size))
            } else {
                Err(status)
            };
            finish(job, r);
        }
    }
    true
}

/// The helper is gone: whatever was still coming won't.
pub fn helper_ended(device: &str) {
    if let Ok(mut jobs) = JOBS.lock() {
        for j in jobs
            .iter_mut()
            .filter(|j| j.device == device && j.outcome.is_none())
        {
            finish(j, Err("the capture stopped before the end".into()));
        }
    }
}

/// How the exports of one device stand.
#[derive(Default, Debug)]
pub struct Summary {
    pub total: usize,
    pub done: usize,
    pub failed: usize,
    pub bytes: u64,
    pub running: bool,
    /// Where the last whole file went.
    pub last: Option<PathBuf>,
    /// Why the last failed one failed, and where its part is.
    pub error: Option<(PathBuf, String)>,
}

pub fn summary(device: &str) -> Option<Summary> {
    let jobs = JOBS.lock().ok()?;
    let mut s = Summary::default();
    for j in jobs.iter().filter(|j| j.device == device) {
        s.total += 1;
        s.bytes += j.written;
        match &j.outcome {
            None => s.running = true,
            Some(Ok(())) => {
                s.done += 1;
                s.last = Some(j.at.clone());
            }
            Some(Err(e)) => {
                s.failed += 1;
                s.error = Some((j.at.clone(), e.clone()));
            }
        }
    }
    (s.total > 0).then_some(s)
}

/// Forgets the finished exports of `device` (the files stay where they were saved).
pub fn clear(device: &str) {
    if let Ok(mut jobs) = JOBS.lock() {
        jobs.retain(|j| j.device != device || j.outcome.is_none());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn target(root: &std::path::Path, dirs: &[&str], name: &str) -> Target {
        Target {
            root: root.to_path_buf(),
            dirs: dirs.iter().map(|s| s.to_string()).collect(),
            name: name.into(),
            replace: false,
        }
    }

    #[test]
    fn an_export_is_written_in_order_and_named_when_whole() {
        let dir = std::env::temp_dir().join(format!("nsbu-export-test-{}", new_id()));
        std::fs::create_dir_all(&dir).unwrap();
        let id = new_id();
        start(&id, "DEV", target(&dir, &["sub"], "a.bin"));
        assert!(
            !take("OTHER", "CONTENT", &format!("{id}\t0\t6869")),
            "another device's line"
        );
        assert!(take("DEV", "CONTENT", &format!("{id}\t0\t6869")));
        assert!(take("DEV", "CONTENT", &format!("{id}\t2\t21")));
        assert!(take("DEV", "CONTENTEND", &format!("{id}\t3\t3\tok")));
        assert_eq!(
            std::fs::read(dir.join("sub").join("a.bin")).unwrap(),
            b"hi!"
        );
        assert!(!dir.join("sub").join("a.bin.partial").exists());

        // Same name again: a number, never over the first.
        let id = new_id();
        start(&id, "DEV", target(&dir, &["sub"], "a.bin"));
        assert!(take("DEV", "CONTENTEND", &format!("{id}\t0\t0\tok")));
        assert_eq!(
            std::fs::read(dir.join("sub").join("a (2).bin")).unwrap(),
            b""
        );
        assert_eq!(
            std::fs::read(dir.join("sub").join("a.bin")).unwrap(),
            b"hi!"
        );

        // Out of order: kept as .partial, said why.
        let id = new_id();
        start(&id, "DEV", target(&dir, &[], "b.bin"));
        assert!(take("DEV", "CONTENT", &format!("{id}\t5\t00")));
        assert!(take("DEV", "CONTENTEND", &format!("{id}\t9\t1\tok")));
        assert!(!dir.join("b.bin").exists() && dir.join("b.bin.partial").exists());
        let s = summary("DEV").unwrap();
        assert_eq!((s.done, s.failed), (2, 1));
        clear("DEV");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
