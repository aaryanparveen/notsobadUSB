//! Files copied off a stick to where you chose. The capture helper reads each one (read-only)
//! and streams it as CONTENT lines; they are written here as they arrive, straight from the
//! reader thread (never through the bounded UI queue), into "<name>.partial" until the whole
//! file is there. No size limit.

use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

struct Job {
    id: String,
    device: String,
    dest: PathBuf,
    part: PathBuf,
    file: Option<std::fs::File>,
    written: u64,
    size: u64,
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

fn partial(dest: &Path) -> PathBuf {
    let mut n = dest.file_name().unwrap_or_default().to_os_string();
    n.push(".partial");
    dest.with_file_name(n)
}

/// Opens "<dest>.partial" and registers the export; the caller then asks the helper for it.
pub fn start(id: &str, device: &str, dest: PathBuf) -> Result<(), String> {
    if let Some(dir) = dest.parent() {
        std::fs::create_dir_all(dir).map_err(|e| format!("{}: {e}", dir.display()))?;
    }
    let part = partial(&dest);
    let file = std::fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(&part)
        .map_err(|e| format!("{}: {e}", part.display()))?;
    if let Ok(mut j) = JOBS.lock() {
        j.push(Job {
            id: id.into(),
            device: device.into(),
            dest,
            part,
            file: Some(file),
            written: 0,
            size: 0,
            outcome: None,
        });
    }
    Ok(())
}

/// The helper never got the request: the export ends here, its empty partial file goes.
pub fn abandon(id: &str, why: &str) {
    if let Ok(mut j) = JOBS.lock() {
        if let Some(job) = j.iter_mut().find(|x| x.id == id) {
            job.file = None;
            let _ = std::fs::remove_file(&job.part);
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

fn finish(job: &mut Job, r: Result<(), String>) {
    if let Some(mut f) = job.file.take() {
        let _ = f.flush();
    }
    job.outcome = Some(match r {
        // Whole: it takes its name (replacing a file you chose to overwrite).
        Ok(()) => std::fs::rename(&job.part, &job.dest)
            .map_err(|e| format!("{}: {e}", job.dest.display())),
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
            let off = f.next().and_then(|x| x.parse::<u64>().ok());
            let bytes = f.next().and_then(unhex);
            let r = match (off, bytes, job.file.as_mut()) {
                (Some(o), Some(b), Some(file)) if o == job.written => file
                    .write_all(&b)
                    .map(|_| job.written += b.len() as u64)
                    .map_err(|e| format!("{}: {e}", job.part.display())),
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
                s.last = Some(j.dest.clone());
            }
            Some(Err(e)) => {
                s.failed += 1;
                s.error = Some((j.part.clone(), e.clone()));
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

    #[test]
    fn an_export_is_written_in_order_and_renamed_when_whole() {
        let dir = std::env::temp_dir().join(format!("nsbu-export-test-{}", new_id()));
        let dest = dir.join("sub").join("a.bin");
        let id = new_id();
        start(&id, "DEV", dest.clone()).unwrap();
        assert!(
            !take("OTHER", "CONTENT", &format!("{id}\t0\t6869")),
            "another device's line"
        );
        assert!(take("DEV", "CONTENT", &format!("{id}\t0\t6869")));
        assert!(take("DEV", "CONTENT", &format!("{id}\t2\t21")));
        assert!(take("DEV", "CONTENTEND", &format!("{id}\t3\t3\tok")));
        assert_eq!(std::fs::read(&dest).unwrap(), b"hi!");
        assert!(!partial(&dest).exists());
        let s = summary("DEV").unwrap();
        assert_eq!((s.done, s.failed, s.bytes), (1, 0, 3));

        let id2 = new_id();
        let dest2 = dir.join("b.bin");
        start(&id2, "DEV", dest2.clone()).unwrap();
        assert!(
            take("DEV", "CONTENT", &format!("{id2}\t5\t00")),
            "out of order"
        );
        assert!(take("DEV", "CONTENTEND", &format!("{id2}\t9\t1\tok")));
        assert!(
            !dest2.exists() && partial(&dest2).exists(),
            "a short file keeps .partial"
        );
        clear("DEV");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
