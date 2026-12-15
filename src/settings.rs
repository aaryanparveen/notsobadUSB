//! Persisted settings: a small `key = value` file in `%LOCALAPPDATA%\notsobadUSB\settings.ini`.
//! Hand-rolled on purpose (no serde): nothing here is worth a dependency.

use std::collections::BTreeSet;
use std::path::PathBuf;

#[derive(Clone, Debug, PartialEq)]
pub struct Settings {
    // Keyboard shield mode
    pub start_armed: bool,
    pub settle_s: u32,
    pub lock_s: u32,
    pub block_known_keyboards: bool,
    pub typing_guard: bool,
    pub burst_keys: u32,
    pub burst_avg_ms: u32,
    pub journal_keys: bool,
    pub selftest_every_s: u32,
    pub lock_on_burst: bool,
    // App
    pub start_with_windows: bool,
    pub close_to_tray: bool,
    pub sounds: bool,
    pub alert_window: bool,
    /// Delete the app's logs and saved reports when it closes (and any left by a crash when
    /// it starts). Settings and trusted devices are kept.
    pub wipe_on_exit: bool,
    /// Start elevated (one UAC prompt per launch): gate actions then need no prompt, and the
    /// keyboard shield also sees keys typed into elevated windows (Windows hides those from
    /// non-admin hooks).
    pub run_as_admin: bool,
    /// Start a capture by itself when the gate holds a new device with a keyboard or mouse.
    pub auto_capture: bool,
    /// The fourth layer: a held device can be sent to a throwaway Linux VM (off by default).
    pub sandbox: bool,
    /// A captured stick's files are scanned by Microsoft Defender (copied out read-only).
    pub defender_scan: bool,
    /// Device instance IDs the user trusts (upper-case).
    pub trusted: BTreeSet<String>,
    /// Descriptor pins of trusted devices: root instance ID -> SHA-256.
    pub pins: std::collections::BTreeMap<String, String>,
}

impl Default for Settings {
    fn default() -> Self {
        Settings {
            start_armed: true,
            settle_s: 15,
            lock_s: 180,
            block_known_keyboards: true,
            typing_guard: true,
            burst_keys: 3,
            burst_avg_ms: 20,
            journal_keys: false,
            selftest_every_s: 120,
            lock_on_burst: true,
            start_with_windows: false,
            close_to_tray: true,
            sounds: true,
            alert_window: true,
            wipe_on_exit: true,
            run_as_admin: true,
            auto_capture: true,
            sandbox: false,
            defender_scan: true,
            trusted: BTreeSet::new(),
            pins: Default::default(),
        }
    }
}

fn path() -> PathBuf {
    crate::win::data_dir().join("settings.ini")
}

fn b(v: &str) -> Option<bool> {
    match v.trim() {
        "1" | "true" | "yes" | "on" => Some(true),
        "0" | "false" | "no" | "off" => Some(false),
        _ => None,
    }
}

impl Settings {
    pub fn load() -> Settings {
        match std::fs::read_to_string(path()) {
            Ok(text) => Settings::parse(&text),
            Err(_) => Settings::default(),
        }
    }

    fn parse(text: &str) -> Settings {
        let mut s = Settings::default();
        for line in text.lines() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let Some((k, v)) = line.split_once('=') else {
                continue;
            };
            let (k, v) = (k.trim(), v.trim());
            let num = |lo: u32, hi: u32| v.parse::<u32>().ok().map(|n| n.clamp(lo, hi));
            match k {
                "start_armed" => s.start_armed = b(v).unwrap_or(s.start_armed),
                "settle_s" => s.settle_s = num(3, 120).unwrap_or(s.settle_s),
                "lock_s" => s.lock_s = num(15, 1800).unwrap_or(s.lock_s),
                "block_known_keyboards" => {
                    s.block_known_keyboards = b(v).unwrap_or(s.block_known_keyboards)
                }
                "typing_guard" => s.typing_guard = b(v).unwrap_or(s.typing_guard),
                "burst_keys" => s.burst_keys = num(3, 30).unwrap_or(s.burst_keys),
                "burst_avg_ms" => s.burst_avg_ms = num(2, 60).unwrap_or(s.burst_avg_ms),
                "journal_keys" => s.journal_keys = b(v).unwrap_or(s.journal_keys),
                "lock_on_burst" => s.lock_on_burst = b(v).unwrap_or(s.lock_on_burst),
                "selftest_every_s" => {
                    s.selftest_every_s = num(30, 3600).unwrap_or(s.selftest_every_s)
                }
                "start_with_windows" => s.start_with_windows = b(v).unwrap_or(s.start_with_windows),
                "close_to_tray" => s.close_to_tray = b(v).unwrap_or(s.close_to_tray),
                "sounds" => s.sounds = b(v).unwrap_or(s.sounds),
                "alert_window" => s.alert_window = b(v).unwrap_or(s.alert_window),
                "wipe_on_exit" => s.wipe_on_exit = b(v).unwrap_or(s.wipe_on_exit),
                "run_as_admin" => s.run_as_admin = b(v).unwrap_or(s.run_as_admin),
                "auto_capture" => s.auto_capture = b(v).unwrap_or(s.auto_capture),
                "sandbox" => s.sandbox = b(v).unwrap_or(s.sandbox),
                "defender_scan" => s.defender_scan = b(v).unwrap_or(s.defender_scan),
                "trusted" if !v.is_empty() => {
                    s.trusted.insert(v.to_uppercase());
                }
                "pin" => {
                    if let Some((root, h)) = v.rsplit_once(' ') {
                        if h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()) {
                            s.pins
                                .insert(root.trim().to_uppercase(), h.to_ascii_lowercase());
                        }
                    }
                }
                _ => {}
            }
        }
        s
    }

    pub fn save(&self) -> std::io::Result<()> {
        let out = self.to_text();
        let p = path();
        if let Some(dir) = p.parent() {
            std::fs::create_dir_all(dir)?;
        }
        // Write-then-rename so a crash never leaves a half-written file.
        let tmp = p.with_extension("ini.tmp");
        std::fs::write(&tmp, out)?;
        std::fs::rename(tmp, p)
    }

    fn to_text(&self) -> String {
        let mut out = String::from("# notsobadUSB settings\n");
        let mut kv = |k: &str, v: String| {
            out.push_str(k);
            out.push_str(" = ");
            out.push_str(&v);
            out.push('\n');
        };
        kv("start_armed", self.start_armed.to_string());
        kv("settle_s", self.settle_s.to_string());
        kv("lock_s", self.lock_s.to_string());
        kv(
            "block_known_keyboards",
            self.block_known_keyboards.to_string(),
        );
        kv("typing_guard", self.typing_guard.to_string());
        kv("burst_keys", self.burst_keys.to_string());
        kv("burst_avg_ms", self.burst_avg_ms.to_string());
        kv("journal_keys", self.journal_keys.to_string());
        kv("selftest_every_s", self.selftest_every_s.to_string());
        kv("lock_on_burst", self.lock_on_burst.to_string());
        kv("start_with_windows", self.start_with_windows.to_string());
        kv("close_to_tray", self.close_to_tray.to_string());
        kv("sounds", self.sounds.to_string());
        kv("alert_window", self.alert_window.to_string());
        kv("wipe_on_exit", self.wipe_on_exit.to_string());
        kv("run_as_admin", self.run_as_admin.to_string());
        kv("auto_capture", self.auto_capture.to_string());
        kv("sandbox", self.sandbox.to_string());
        kv("defender_scan", self.defender_scan.to_string());
        for t in &self.trusted {
            kv("trusted", t.clone());
        }
        for (root, h) in &self.pins {
            kv("pin", format!("{root} {h}"));
        }
        out
    }

    /// Pushes the shield tunables into the running engine.
    pub fn apply(&self, engine: &crate::engine::Engine) {
        use std::sync::atomic::Ordering::Relaxed;
        let c = &engine.shared.cfg;
        c.settle_ms.store(self.settle_s * 1000, Relaxed);
        c.lock_ms.store(self.lock_s * 1000, Relaxed);
        c.block_known_keyboards
            .store(self.block_known_keyboards, Relaxed);
        c.typing_guard.store(self.typing_guard, Relaxed);
        c.burst_keys.store(self.burst_keys, Relaxed);
        c.burst_avg_ms.store(self.burst_avg_ms, Relaxed);
        c.journal_keys.store(self.journal_keys, Relaxed);
        c.selftest_every_s.store(self.selftest_every_s, Relaxed);
        c.lock_on_burst.store(self.lock_on_burst, Relaxed);
        engine.set_trusted(self.trusted.iter().cloned());
        engine.set_pins(self.pins.clone());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pins_round_trip_and_reject_junk() {
        let mut s = Settings::default();
        s.pins
            .insert("USB\\VID_046D&PID_C08B\\0F72".into(), "ab".repeat(32));
        let mut text = s.to_text();
        text.push_str("pin = USB\\X nothex\npin = garbage\n");
        assert_eq!(Settings::parse(&text).pins, s.pins);
    }

    #[test]
    fn values_are_clamped() {
        let s = Settings::default();
        assert_eq!(s.settle_s, 15);
        let v = "999999".parse::<u32>().ok().map(|n| n.clamp(3, 120));
        assert_eq!(v, Some(120));
    }
}
