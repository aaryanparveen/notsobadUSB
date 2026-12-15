//! Event bus: the single consumer of engine events.
//!
//! Writes the JSONL journal, notices when a block window ends, runs hook self-tests
//! (and re-installs the hook if Windows dropped it), and forwards events to the UI.

use std::fs::{File, OpenOptions};
use std::io::{BufWriter, Write};
use std::path::PathBuf;
use std::sync::atomic::Ordering::*;
use std::sync::mpsc::{Receiver, RecvTimeoutError, Sender};
use std::time::Duration;

use super::{BlockReason, Engine, Event, IfaceClass, Stamped, hook};
use crate::win::{json_str, local_clock, local_timestamp, tick_ms};

struct Journal {
    dir: PathBuf,
    day: String,
    out: Option<BufWriter<File>>,
}

impl Journal {
    fn new() -> Self {
        Journal {
            dir: crate::win::data_dir().join("logs"),
            day: String::new(),
            out: None,
        }
    }

    fn write(&mut self, stamp: &str, body: &str) {
        let day = &stamp[..10];
        if self.out.is_none() || self.day != day {
            let _ = std::fs::create_dir_all(&self.dir);
            let path = self.dir.join(format!("notsobadusb-{day}.jsonl"));
            self.out = OpenOptions::new()
                .create(true)
                .append(true)
                .open(path)
                .ok()
                .map(BufWriter::new);
            self.day = day.to_string();
        }
        if let Some(out) = self.out.as_mut() {
            let _ = writeln!(out, "{{\"t\":{},{}}}", json_str(stamp), body);
        }
    }

    fn flush(&mut self) {
        if let Some(out) = self.out.as_mut() {
            let _ = out.flush();
        }
    }
}

fn class_json(c: IfaceClass) -> String {
    json_str(c.label())
}

/// JSON body for the journal, or `None` for events that are not journaled.
fn to_json(ev: &Event, record_keys: bool) -> Option<String> {
    Some(match ev {
        Event::Armed { baseline } => format!("\"event\":\"ARMED\",\"baseline_devices\":{baseline}"),
        Event::Disarmed => "\"event\":\"DISARMED\"".into(),
        Event::HookInstalled { ok, err } => {
            format!("\"event\":\"HOOK_INSTALLED\",\"ok\":{ok},\"err\":{err}")
        }
        Event::WatchRegistered { ok } => format!("\"event\":\"DEVNOTIFY_REGISTERED\",\"ok\":{ok}"),
        Event::SelfTest { ok, elevated_fg } => {
            format!(
                "\"event\":\"{}\",\"elevated_foreground\":{elevated_fg}",
                if *ok {
                    "SELFTEST_OK"
                } else {
                    "SELFTEST_FAILED"
                }
            )
        }
        Event::Iface(i) => format!(
            "\"event\":\"{}\",\"class\":{},\"guid\":{},\"instance\":{},\"new\":{},\"usb\":{},\"usb_root\":{},\"iface\":{}",
            if i.arrival {
                "IFACE_ARRIVAL"
            } else {
                "IFACE_REMOVAL"
            },
            class_json(i.class),
            json_str(&i.guid),
            json_str(&i.instance),
            i.is_new,
            i.on_usb,
            i.usb_root
                .as_deref()
                .map(json_str)
                .unwrap_or_else(|| "null".into()),
            json_str(&i.path)
        ),
        Event::Volume { arrival, letters } => {
            format!(
                "\"event\":\"{}\",\"letters\":{}",
                if *arrival {
                    "VOLUME_MOUNTED"
                } else {
                    "VOLUME_REMOVED"
                },
                json_str(letters)
            )
        }
        Event::BlockStart { reason, until } => format!(
            "\"event\":\"BLOCK_START\",\"reason\":{},\"seconds\":{:.1}",
            json_str(reason.label()),
            until.saturating_sub(tick_ms()) as f64 / 1000.0
        ),
        Event::BlockExtended { reason, until } => format!(
            "\"event\":\"BLOCK_EXTENDED\",\"reason\":{},\"seconds\":{:.1}",
            json_str(reason.label()),
            until.saturating_sub(tick_ms()) as f64 / 1000.0
        ),
        Event::BlockEnd {
            keys,
            threat,
            released,
        } => {
            format!(
                "\"event\":\"BLOCK_END\",\"keys_blocked\":{keys},\"threat\":{threat},\"released_by_user\":{released}"
            )
        }
        Event::Key(k) => {
            if !record_keys {
                return None;
            }
            format!(
                "\"event\":\"KEY_BLOCKED\",\"vk\":{},\"scan\":{},\"up\":{},\"injected\":{},\"flags\":{},\"time\":{}",
                k.vk, k.scan, k.up, k.injected, k.flags, k.time
            )
        }
        Event::Burst { rule, ms } => format!(
            "\"event\":\"TYPING_RULE\",\"rule\":\"{rule:?}\",\"ms\":{ms},\"why\":{}",
            json_str(rule.label())
        ),
        Event::CodeAccepted(_) => "\"event\":\"UNLOCK_CODE_ACCEPTED\"".into(),
        Event::CodeExhausted => "\"event\":\"UNLOCK_CODE_EXHAUSTED\"".into(),
        Event::KeyboardsTrusted(ids) => format!(
            "\"event\":\"KEYBOARDS_TRUSTED\",\"instances\":[{}]",
            ids.iter()
                .map(|i| json_str(i))
                .collect::<Vec<_>>()
                .join(",")
        ),
        Event::LockWorkstation { why } => {
            format!("\"event\":\"WORKSTATION_LOCKED\",\"why\":{}", json_str(why))
        }
        // The code itself is never written anywhere.
        Event::UnlockCode(_) => "\"event\":\"UNLOCK_CODE_ISSUED\"".into(),
        Event::Alert {
            level,
            class,
            instance,
        } => format!(
            "\"event\":\"ALERT\",\"level\":\"{:?}\",\"class\":{},\"instance\":{}",
            level,
            class_json(*class),
            json_str(instance)
        ),
        Event::KeyboardGone { instance } => format!(
            "\"event\":\"NEW_KEYBOARD_REMOVED\",\"instance\":{}",
            json_str(instance)
        ),
        Event::Note(s) => format!("\"event\":\"NOTE\",\"text\":{}", json_str(s)),
        Event::Enumerated { .. } => return None,
        // Key content stays in memory; the journal only records that keys slipped through.
        Event::Slipped(keys) => format!(
            "\"event\":\"KEYS_SLIPPED\",\"count\":{}",
            keys.iter().filter(|k| !k.up).count()
        ),
        Event::IdentityChanged { root, why } => format!(
            "\"event\":\"IDENTITY_CHANGED\",\"root\":{},\"why\":{}",
            json_str(root),
            json_str(why)
        ),
        Event::Pinned { root, .. } => {
            format!("\"event\":\"PINNED\",\"root\":{}", json_str(root))
        }
        Event::SwitchedOff { root, class } => format!(
            "\"event\":\"SWITCHED_OFF\",\"root\":{},\"class\":{}",
            json_str(root),
            class_json(*class)
        ),
        Event::SwitchedOffEnded { root, allowed } => format!(
            "\"event\":\"SWITCHED_OFF_ENDED\",\"root\":{},\"allowed\":{allowed}",
            json_str(root)
        ),
        Event::Capture { .. } => return None,
        Event::ShortcutPassed { combo } => format!(
            "\"event\":\"SHORTCUT_PASSED\",\"combo\":{}",
            json_str(combo)
        ),
        Event::HookLate { count, max_ms } => {
            format!("\"event\":\"HOOK_LATE\",\"count\":{count},\"max_ms\":{max_ms}")
        }
        Event::GateResult {
            action,
            ok,
            message,
        } => format!(
            "\"event\":\"GATE\",\"action\":{},\"ok\":{ok},\"message\":{}",
            json_str(action),
            json_str(message)
        ),
        Event::RunSelfTest | Event::ShowWindow | Event::Tray(_) | Event::Quit => return None,
    })
}

pub fn spawn(
    engine: Engine,
    rx: Receiver<Event>,
    ui: Sender<Stamped>,
    wake: Box<dyn Fn() + Send + Sync>,
) {
    let _ = std::thread::Builder::new().name("notsobadusb-bus".into()).spawn(move || {
        let shared = engine.shared.clone();
        let mut journal = Journal::new();
        let mut in_block = false;
        let mut episode_keys = 0u32;
        let mut episode_threat = false;
        let mut selftest_deadline: Option<u64> = None;
        let mut selftest_retry = false;
        let mut next_selftest = u64::MAX;
        let mut last_lock = 0u64;
        let mut elevated_locked = false;
        let lock_ws = |last: &mut u64| -> bool {
            // Rate-limited: one LockWorkStation per 5 s is plenty.
            if tick_ms().saturating_sub(*last) < 5_000 {
                return false;
            }
            *last = tick_ms();
            unsafe { windows_sys::Win32::System::Shutdown::LockWorkStation() != 0 }
        };

        loop {
            let now = tick_ms();
            let mut wait = 60_000u64;
            if in_block {
                wait = wait.min(100);
            }
            if let Some(d) = selftest_deadline {
                wait = wait.min(d.saturating_sub(now).max(1));
            }
            if shared.armed.load(Acquire) && next_selftest != u64::MAX {
                wait = wait.min(next_selftest.saturating_sub(now).max(1));
            }

            // Hook lateness is counted in the callback; reported from here (checked at least
            // once a second while armed).
            let late = shared.hook_late.swap(0, Relaxed);
            let late_ev = (late > 0).then(|| Event::HookLate { count: late, max_ms: shared.hook_late_max.swap(0, Relaxed) });
            let wait = if shared.armed.load(Acquire) { wait.min(1_000) } else { wait };

            let mut batch = Vec::new();
            match rx.recv_timeout(Duration::from_millis(wait)) {
                Ok(ev) => {
                    batch.push(ev);
                    while let Ok(ev) = rx.try_recv() {
                        batch.push(ev);
                        if batch.len() > 4096 {
                            break;
                        }
                    }
                }
                Err(RecvTimeoutError::Timeout) => {}
                Err(RecvTimeoutError::Disconnected) => break,
            }
            if let Some(e) = late_ev {
                batch.push(e);
            }
            // The all-keys hold after a new USB device only covers the moment before Windows
            // shows whether it is a keyboard. 3 s after the latest arrival with no keyboard or
            // mouse held, it ends (a keyboard that appears later is switched off or held then).
            {
                let now = tick_ms();
                if shared.deadline(BlockReason::NewDevice) > now && now.saturating_sub(shared.last_usb_arrival.load(Acquire)) >= 3_000 && !shared.keyboard_held() {
                    shared.end_reason(BlockReason::NewDevice, 0);
                }
            }
            // A switched-off device that was unplugged: nothing left to decide.
            for root in shared.switched_off_gone() {
                batch.push(Event::SwitchedOffEnded { root, allowed: false });
            }

            let mut quit = false;
            let mut outgoing = Vec::with_capacity(batch.len() + 2);
            for ev in batch {
                match &ev {
                    Event::RunSelfTest => {
                        if shared.armed.load(Acquire) {
                            shared.selftest_seen.store(false, Release);
                            hook::inject_selftest();
                            selftest_deadline = Some(tick_ms() + 400);
                        }
                        continue;
                    }
                    Event::Quit => {
                        quit = true;
                        continue;
                    }
                    Event::Armed { .. } => {
                        next_selftest = tick_ms() + shared.cfg.selftest_every_s.load(Relaxed) as u64 * 1000;
                    }
                    Event::Disarmed => {
                        next_selftest = u64::MAX;
                        selftest_deadline = None;
                        if in_block {
                            in_block = false;
                            outgoing.push(Event::BlockEnd { keys: episode_keys, threat: episode_threat, released: true });
                        }
                    }
                    Event::BlockStart { reason, .. } => {
                        in_block = true;
                        episode_keys = 0;
                        episode_threat = reason.is_threat();
                        elevated_locked = false;
                    }
                    Event::BlockExtended { reason, .. } => {
                        in_block = true;
                        episode_threat |= reason.is_threat();
                    }
                    Event::Key(_) => episode_keys += 1,
                    Event::LockWorkstation { .. } => {
                        lock_ws(&mut last_lock);
                    }
                    Event::CodeAccepted(code) => {
                        let (ids, next) = shared.accept_code(*code);
                        if ids.is_empty() {
                            // Stale match: nothing released; show the current code.
                            if let Some(c) = next {
                                outgoing.push(Event::UnlockCode(c));
                            }
                            continue;
                        }
                        if next.is_none() {
                            shared.end_reason(super::BlockReason::NewKeyboard, 0);
                        }
                        // Persistent trust only for devices with a unique serial; a serial-less
                        // device (instance ID = port, e.g. a Flipper in BadUSB mode) is trusted
                        // until it is unplugged, then held again next time.
                        let (persist, session): (Vec<String>, Vec<String>) = ids.iter().cloned().partition(|id| crate::device::cfg::has_unique_serial(id));
                        if let Ok(mut t) = shared.trusted.write() {
                            t.extend(ids.iter().cloned());
                        }
                        if let Ok(mut s) = shared.session_trusted.write() {
                            s.extend(session.iter().cloned());
                        }
                        outgoing.push(ev);
                        if !session.is_empty() {
                            outgoing.push(Event::Note(format!("{} interface(s) trusted until unplugged (no unique serial number)", session.len())));
                        }
                        outgoing.push(Event::KeyboardsTrusted(persist));
                        if let Some(c) = next {
                            outgoing.push(Event::UnlockCode(c));
                        }
                        continue;
                    }
                    Event::CodeExhausted => {
                        let c = shared.rotate_code();
                        lock_ws(&mut last_lock);
                        outgoing.push(Event::LockWorkstation { why: "three wrong unlock attempts; new code issued" });
                        if c != 0 {
                            outgoing.push(Event::UnlockCode(c));
                        }
                        continue;
                    }
                    _ => {}
                }
                outgoing.push(ev);
            }

            // An unknown keyboard is still attached at the cap: never release silently.
            // Lock the workstation (Windows' own lock screen is out of a BadUSB's reach
            // without the password) and start another hold period.
            let kb_deadline = shared.deadline(super::BlockReason::NewKeyboard);
            if in_block && shared.keyboard_held() && kb_deadline != 0 && kb_deadline <= tick_ms() {
                let lock = shared.cfg.lock_ms.load(Relaxed) as u64;
                shared.block_for(lock, super::BlockReason::NewKeyboard);
                if lock_ws(&mut last_lock) {
                    outgoing.push(Event::LockWorkstation { why: "unknown keyboard still attached at the hold cap" });
                }
            }
            // An elevated window in front is invisible to a non-admin hook (UIPI): during a
            // threat, lock instead of letting keys reach it.
            if in_block && episode_threat && !elevated_locked && crate::win::foreground_elevated() {
                elevated_locked = true;
                if lock_ws(&mut last_lock) {
                    outgoing.push(Event::LockWorkstation { why: "elevated window in front during a threat" });
                }
            }

            // Block window ended?
            if in_block && !shared.blocking() {
                in_block = false;
                let released = shared.block_until.load(Acquire) == 0;
                outgoing.push(Event::BlockEnd { keys: episode_keys, threat: episode_threat, released });
                shared.threat.store(false, Release);
            }

            // Self-test verdict.
            if let Some(d) = selftest_deadline {
                if tick_ms() >= d {
                    selftest_deadline = None;
                    let ok = shared.selftest_seen.load(Acquire);
                    let elevated_fg = crate::win::foreground_elevated();
                    outgoing.push(Event::SelfTest { ok, elevated_fg });
                    if !ok && !selftest_retry && !elevated_fg {
                        // Windows may have dropped the hook (LowLevelHooksTimeout): re-install, re-test.
                        selftest_retry = true;
                        engine.reinstall_hook();
                        next_selftest = tick_ms() + 600;
                    } else {
                        selftest_retry = false;
                        next_selftest = tick_ms() + shared.cfg.selftest_every_s.load(Relaxed) as u64 * 1000;
                    }
                }
            }
            if shared.armed.load(Acquire) && !in_block && selftest_deadline.is_none() && tick_ms() >= next_selftest {
                // Injected keys reset the idle timer: a self-test while the user is away
                // would keep the screen from auto-locking. Only test while they are active.
                if crate::win::idle_ms() < 30_000 {
                    shared.selftest_seen.store(false, Release);
                    hook::inject_selftest();
                    selftest_deadline = Some(tick_ms() + 400);
                    next_selftest = u64::MAX - 1;
                } else {
                    next_selftest = tick_ms() + 15_000;
                }
            }

            if outgoing.is_empty() && !quit {
                continue;
            }
            let record_keys = shared.cfg.journal_keys.load(Relaxed);
            let stamp = local_timestamp();
            let clock = local_clock();
            let tick = tick_ms();
            for ev in outgoing {
                if let Some(body) = to_json(&ev, record_keys) {
                    journal.write(&stamp, &body);
                }
                let _ = ui.send(Stamped { clock: clock.clone(), stamp: stamp.clone(), tick, ev });
            }
            journal.flush();
            wake();
            if quit {
                break;
            }
        }
        journal.flush();
    });
}
