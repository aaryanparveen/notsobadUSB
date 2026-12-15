# Keyboard and mouse shield: adversarial review

*2026-12-15. Scope: user-mode keyboard/mouse shield only. I read the working tree including the uncommitted diff in `src/engine/{hook,mod,watch,bus}.rs` and `src/device/cfg.rs`, plus `settings.rs`, `ui/{state,mod,dock,rail,settings_view}.rs`, `tray.rs`, `win.rs` and `main.rs`. I also read the running instance's real journal (§0, §6). No source files were changed.*

**Evidence tags:**
- **V**: verified in the code or the journal.
- **W**: Windows behaviour I am confident of.
- **?**: needs a measurement on real hardware before you rely on it.

**Severity:**
- **Critical**: a stock tool with default settings gets keystrokes through.
- **High**: a full bypass under a realistic condition, or a user lockout.
- **Medium**: a partial leak, a denial of service, or a bypass that needs an uncommon condition.
- **Low**: minor.
- **Info**: no action needed.

---

## 0. Ground truth: what was actually tested

1. **The binary under test is stale.** The running GUI is PID 27080, `target\x86_64-pc-windows-msvc\release\notsobadusb.exe`.
   - It was built at 01:52:12 and launched from Explorer at 01:53:16.
   - That build predates commit `eab14d5` (01:57) and every uncommitted change (02:02).
   - Its `hook.rs` has no `WH_MOUSE_LL`, no R0 chord rule, no masked Win/Alt release and no session-only trust. Check: `git show 1b65f82:src/engine/hook.rs | grep -i mouse` returns nothing.
   - So **"the mouse was not blocked" is exactly what that binary does.** WIN+R was also tested without R0. **V**
2. **In that instance, every Flipper session was held.** Its real journal (location in §6) shows:
   - Three Flipper sessions (`046D:C529`, port instance `5&274d72c6&0&1`) at 01:54:11, 01:54:42 and 01:57:10.
   - 23, 3042 and 3002 keys blocked.
   - Zero `KEYS_SLIPPED`, zero `TYPING_RULE`, zero `UNLOCK_CODE_ACCEPTED`. **V**
3. **The instant-lock bug fired in two sessions.**
   - `WORKSTATION_LOCKED "unknown keyboard still attached at the hold cap"` is logged in the same millisecond as the keyboard arrival (01:54:11.990, 01:54:42.574).
   - No `BLOCK_EXTENDED … unknown keyboard present` line was logged, so the UI never got a threat event. The takeover never appeared, so **the unlock code was never displayed** in those sessions.
   - Those `BLOCK_END` lines say `threat:false`.
   - The Flipper's payload ran while the lock screen was up, so its keystrokes went to the Windows password box. **V**
4. **The code-acceptance trust and the WIN+R leak are not in either journal.**
   - They happened in another instance or build.
   - The pre-rename `goodusb.exe` logs to `%LOCALAPPDATA%\goodUSB`.
   - The 01:41 instance in the sandboxed journal never armed: it has no `ARMED` line. **V**
5. **Self-test failed five times.** The failures are at 01:57:03 and 01:57:04 (after a re-arm), 02:07:07 and 02:07:08 (8 s after a hold), and 02:13:03 (after a re-arm). The bus's single reinstall-and-retry did not fix the first two pairs.
   - The hook was blocking keys again within minutes: 02:07:48 to 02:08:46 logs 19 keys blocked.
   - Either `SendInput` was refused or the hook was briefly not being called. The code cannot tell which, because it ignores `SendInput`'s return value. **V**
6. **At arm, the user's own mouse was held.** The Logitech G502 (`046D:C08B`, serial `0F7233613531`) was held as an "unknown keyboard" through its macro keyboard collection `MI_01&Col01`.
   - In the current tree that also blocks the mouse.
   - The takeover could not name the device (L9), so the user unplugged the mouse to get the keyboard back. **V**

---

## 1. Scenario table

`file:line` refers to the working tree.

### 1.1 Timing

| ID | Attacker / condition | What happens (evidence) | Leaks? | Sev |
|---|---|---|---|---|
| T1 | 0 ms-delay Ducky/Pico on re-plug, drivers already installed | `on_instance` stores the NewDevice deadline. Journal: the hold started 12–24 ms before the USB interface and 52–61 ms before the keyboard interface, so the early signal wins on this PC. But before calling `block_for` (watch.rs:257-265), `on_instance` does a mutex lock, a HashMap insert, a `cfg::usb_root` CfgMgr walk and a channel send (watch.rs:240-249). The comment calls this "one atomic store". Only `DEVICEINSTANCEENUMERATED` is handled (watch.rs:231). User-mode PnP delivery is asynchronous to win32k opening the keyboard. **V/?** | Y* (race, unmeasured under load) | Medium |
| T2 | Window between enumeration and the keyboard/mouse interface arrival | Keys are held by NewDevice, which is not a threat. The mouse is **not** blocked: `mouse_blocked` needs a held device or a threat (mod.rs:308-310). `release_locked()` is false (mod.rs:609-611), so disarm, Quit and every setting are clickable. The elevated-foreground check needs `episode_threat` (bus.rs:269), so it is skipped. **V** | Y (mouse, elevated window) | Medium |
| T3 | Right after the 15 s settle | A new untrusted keyboard or mouse stays held: `held_keyboards>0` keeps `blocking()` true (mod.rs:303). A baseline, internal, trusted or cloned keyboard only gets `KeyboardArrival`, a plain 15 s timer that is not a threat (watch.rs:187-190), then types freely; only R0–R3 remain. **V** | Y for known identities | High |
| T4 | Human-paced payload: 120–250 ms jittered gaps, 20–80 ms dwell, from any device that is not held | R1 needs 3 gaps ≤ 20 ms, R2 needs 15 gaps ≤ 40 ms with CV < 0.3, R3 needs 6 dwells < 15 ms (hook.rs:199-224). None fires. R0 fires only on modifier→key ≤ 4 ms. **V** | **Y** | High |
| T5 | Stock Flipper `STRING`, any `STRING_DELAY`, device already trusted | `ducky_string` sends press and release in consecutive reports, so dwell ≈ one poll interval. R3 fires on the 6th key-up, but that key's down was already delivered, so 5–6 characters land (e.g. `notepa`). With delay 0, R1 fires on the 4th down. **V/W** | Y (≤ 6 characters) | Low |
| T6 | Flipper `HOLD x` / `DELAY 30` / `RELEASE x` per character, `DELAY` ≥ 50 ms between characters | No rule fires; the whole payload lands. **V** | **Y** | High |
| T7 | Long `DELAY 300000`, then the payload | A new device stays held while attached; the cap renews and locks (bus.rs:259-266). A known device has nothing to wait out. **V** | N (new) / Y (known) | — |
| T8 | Bursts of 3 keys separated by pauses > 60 ms | R1 looks at the newest 4 downs: `[pause, x, x]` never gives 3 small gaps. Every blocked key and every rule hit calls `reset_timing` (hook.rs:373, 426), so the first 3 downs (R1) or 5 key-ups (R3) after every hold are free. With dwell ≥ 15 ms the attacker gets unlimited 3-key bursts. **V** | Y | Medium |
| T9 | Retry after an R0 hold | R0 holds for `settle_ms` (15 s, minimum 3 s) and sends **no** LockWorkStation (hook.rs:387-396; compare 442-444). A `DELAY 16000` and a retry is free. **V** | Y* | Low |

### 1.2 Identity

| ID | Attacker / condition | What happens (evidence) | Leaks? | Sev |
|---|---|---|---|---|
| I1 | **Unlock code typed on the user's own keyboard** | The hook matches any hardware digits and cannot tell keyboards apart (hook.rs:321-360). The bus then trusts every interface in the issued set (bus.rs:210-241, mod.rs:352-383). The takeover tells the user to "Type it on that keyboard to trust it" (dock.rs:337, 339). But the user's own keyboard is locked too, so typing the code there is the natural way to get it back, and that trusts the attacker. **V** | **Y** | **Critical** |
| I2 | Two devices held at once, e.g. the user's keyboard held at arm plus the attacker | One code is bound to the whole held set (mod.rs:324-347) and releases and trusts all of it. The takeover names only the first held device (dock.rs:263). **V** | Y | High |
| I3 | Mouse or other non-keyboard device present at arm | Arm re-checks keyboards only (mod.rs:618-631). A mouse-only BadUSB present at arm is baseline and is never held. **V** | Y (mouse) | Low |
| I4 | Device claims the local-machine container: a port that ACPI marks non-removable, or a device-supplied ContainerID (**?**) | `is_internal` runs only at arm (mod.rs:590, 625), and internal entries never leave the baseline (mod.rs:496-498). Such a device is never held. A serial-less device with the same VID:PID on that port later inherits "known" forever and gets only the 15 s `KeyboardArrival`. **V/?** | Y* | Medium |
| I5 | Clone of a persistently trusted device's VID/PID/serial (Key Croc, O.MG, Pico) | The trust key is the HID child instance ID, which derives from VID+PID+serial and is the same on any port. A clone gets the same ID, passes `is_known`, gets 15 s, then types freely. `has_unique_serial` only checks `CM_DEVCAP_UNIQUEID` (cfg.rs:364-369): the device *reported* a serial. It never checks that the serial is unique across units (`0`, `111111111111`). The G502's serial is readable by any process. **V** | Y | High (targeted) |
| I6 | Serial-less device (the Flipper's `5&274d72c6&0&1`) under session trust | Session trust is dropped on interface removal (watch.rs:199-212, mod.rs:485-492). But removal handling sits *after* `if !armed \|\| !on_usb { return; }` (watch.rs:143), so an unplug while disarmed keeps the trust, and re-arm checks `trusted` (mod.rs:624). If the device leaves between the hook's match and the bus's `has_unique_serial` (`locate` fails), the ID enters `trusted` after its removal already fired, and stays trusted until restart. **V** | Y* | Medium |
| I7 | "Same instance ID across mode switch" | VID/PID are part of the instance ID: CDC `0483:5740\flip_AirPods` versus HID `046D:C529\5&274d72c6&0&1` in the journal. `ID 0483:5740` still gives a port-based ID that differs from the serial one. Re-enumeration drops session trust and re-holds. **V** | N | Info |
| I8 | Device behind a hub or dock | `usb_root` stops below the first hub (cfg.rs:109-129). A hub arrival triggers NewDevice. **V** | N | Info |
| I9 | Bluetooth Classic/LE keyboard (ESP32 BLE keyboard, Flipper "Bad KB" builds) | IDs like `HID\{00001124-…}_VID&…` or `HID\{00001812-…}_Dev_VID&…` don't match `usb_ish` (watch.rs:98-103) and have no USB root, so `on_interface` returns at watch.rs:143. Arm skips them (mod.rs:625) and so does `on_instance` (watch.rs:254). They are never held; only R0–R3 apply. Pairing needs user action or a known identity. **V** | Y | Medium |
| I10 | I²C/PS/2 internal keyboards, virtual HID (`HID_DEVICE_SYSTEM_VHF`), RDP/VM keyboards | They are not USB, so never held. The G502's VHF child got a `usb_root` (journal) but is class `HID`, not keyboard. Creating a VHF device needs a driver or a vendor service. **V** | Y* | Low |
| I11 | Touchscreen or pen digitizer HID (usage page 0x0D) | It registers no keyboard or mouse interface, so it is class `Hid` and gets only the 15 s NewDevice hold. Touch and pen input most likely bypass `WH_MOUSE_LL` (**?**). An attacker can then tap absolute positions: Start, On-Screen Keyboard (OSK), injected typing, and no rule applies (R10). **V/?** | Y* | High (verify) |
| I12 | Consumer / System Control collections (AL Calculator, browser, Sleep/Power) | Class `Hid`: 15 s, then free. **V** | Y | Low |

### 1.3 Rules

| ID | Attacker / condition | What happens (evidence) | Leaks? | Sev |
|---|---|---|---|---|
| R1 | `GUI r` as one HID report (Flipper, Ducky, Digispark, pico-ducky) | kbdhid turns one report into one LL event per scan code. The modifier byte comes first in the boot descriptor, so LWin make precedes R make. Each callback is stamped with QPC on entry, so the gap is the raw-input-thread round trip, normally well under 1 ms. R0 blocks R and starts a 15 s TypingBurst hold (hook.rs:380-406). LWin's down was delivered; its up is swallowed and replayed masked (hook.rs:292-312, 623-630). **This works in the current tree, not in the tested binary.** Any LL hook installed *after* ours runs first and adds its latency to the gap. **V/W/?** | N | — |
| R2 | Modifier and key in separate reports ≥ 5 ms apart (`HOLD GUI`, `DELAY 10`, `STRING r`, `RELEASE GUI`; custom firmware; bInterval ≥ 5) | The gap exceeds `CHORD_US`, so R0 does not fire and Run opens. **V** | **Y** | High |
| R3 | Lone `GUI`, then `STRING cmd`, `DELAY 100`, `ENTER` | No non-modifier key follows Win within 4 ms, so no R0. Three fast downs give only 2 gaps, so no R1; 4 dwells, so no R3; `ENTER` 100 ms later breaks R1 anyway. Start search launches the app. **V** | **Y** | High |
| R4 | Stale `mod_down` after Win+L, Ctrl+Alt+Del, or a modifier released into an elevated window | hook.rs:458 keeps the old timestamp when `mod_down[i]` is already non-zero. The up happened on another desktop or was hidden by UIPI, so it stays stale until the user next presses that modifier. The attacker's first chord then measures from the stale time and R0 is blind. **V/W** | Y | Medium |
| R5 | R0 false positives: Copilot key (LWin+LShift+F23 in one report), Office key, laptop Fn keys mapped to Win+P or Win+Tab, keyboard macro keys, KVMs, any human chord that lands in one 8 ms poll | Each is a hardware chord ≤ 4 ms: 15 s threat hold, mouse blocked, takeover "MACHINE TYPING DETECTED". **V/W** | FP | Medium (users will turn it off) |
| R6 | R1 false positives: gaming (W, A, Shift, Space within 20 ms each), NKRO mashing, steno, barcode scanners, YubiKey OTP | 3 gaps ≤ 20 ms: `lock_ms` (180 s) hold plus LockWorkStation (hook.rs:433-444), mouse blocked. There is no release path: the code needs `keyboard_held()` (hook.rs:322). **V** | FP (3-minute lockout) | Medium |
| R7 | R3 false positives: laptop EC hotkeys that send make and break instantly (volume or mute pressed 6 times), rapid-trigger keyboards | 6 dwells < 15 ms: 180 s hold plus lock. **?** (depends on the laptop) | FP | Low–Med |
| R8 | R3 fires on a key-up whose down was delivered | The hit path returns 1 without clearing `delivered` and without a masked release (hook.rs:425-448). Windows keeps that key logically down. If it is Shift, Ctrl or Win, the user's keystrokes after the 3-minute hold become shortcuts until they press that key again. **V** | Side effect | Low–Med |
| R9 | Auto-repeat and rollover | A down with `down_at[vk] != 0` is treated as a repeat (hook.rs:180-182). Correct. A stale `down_at` after a missed up costs one real press. **V** | N | Info |
| R10 | Injected input: OSK, touch keyboard, Voice Access, AutoHotkey, `SendInput` from any process | Exempt from every rule outside a hold (hook.rs:380, 410). A mouse that isn't blocked can drive the OSK and type with no detection: a known or trusted device, or any device during a non-threat hold. **V** | **Y** | High (combined with I1, M2) |
| R11 | QPC arithmetic, ring indexing | `now_us` uses i128 and a frequency ≥ 1 (hook.rs:117-122). `gaps()` is bounded (R1 gaps clamped to 2..30, ring of 32). `check()` allocates `Vec`s inside the callback (hook.rs:201, 207, 218), which contradicts the header comment. **V** | N | Info |

### 1.4 Hook reliability

| ID | Attacker / condition | What happens (evidence) | Leaks? | Sev |
|---|---|---|---|---|
| H1 | **Ctrl+Alt+Del → Task Manager while the BadUSB is held** (admin account) | Ctrl+Alt+Del can't be blocked, and the secure desktop isn't hooked. Task Manager auto-elevates for admins, so UIPI hides every key sent to it from our hook. Path: "Run new task" → tick the administrator box → elevated cmd → payload, all typed by a **held** device. The only defence: the bus polls `foreground_elevated()` at most every 100 ms during *threat* episodes, locks **once per episode** (`elevated_locked`, bus.rs:269-274), is rate-limited to 5 s (bus.rs:132-139), and `LockWorkStation` is asynchronous. After the user unlocks, there is no second lock. **V/W/?** (the race needs measuring) | **Y** | **Critical** |
| H2 | Elevated window in front during the 15 s settle, a `KeyboardArrival`/`Manual` hold, or after trust | The elevated check requires `episode_threat` (bus.rs:269). Keys reach the elevated window; R0–R3 never see them. **V/W** | Y | High |
| H3 | UAC consent / secure desktop | Not hooked. While a device is held, the keys that raise UAC are blocked on the normal desktop, but any prompt raised another way (the H1 path, the gate toggle U1) can be answered with Alt+Y. `foreground_elevated()` returns false when `GetForegroundWindow` is NULL (win.rs:137-140), which is the case while the secure desktop is up. **V/W** | Y* | Medium |
| H4 | Lock screen as the response | The cap, R1–R3, code exhaustion and the elevated check all call LockWorkStation. The still-typing BadUSB then types into LogonUI: wrong password or PIN attempts, account lockout policy, Windows Hello PIN lockout. The journal shows two instant locks while a Flipper payload was running. **V/W** | DoS | Medium |
| H5 | Hook dies or misses events | Self-tests are skipped while `in_block` (bus.rs:302), so an indefinite hold is never re-verified. The reinstall happens on the same thread (hook.rs:582-588); the research says use a fresh thread. After one failed retry the bus only reschedules: no lock, no respawn, just an amber footer (bus.rs:291-299). The mouse hook is never tested. `inject_selftest`'s `SendInput` count is ignored (bus.rs:176, 307), so a refused injection looks like a dead hook. The journal has 5 such failures. **V** | Y* | Medium |
| H6 | Disarm → re-arm race | The old hook thread's exit path calls `uninstall()` on the **global** `HOOK`/`MHOOK` and zeroes `HOOK_TID` (hook.rs:594-595, 521-533). If it runs after the new thread installed its hooks (old thread busy, system loaded), the new hooks are removed and `HOOK_TID=0`, which makes `request_reinstall` a no-op (hook.rs:606-611). Result: the shield shows armed with no hook until the next re-arm. **V** | Y* | Medium |
| H7 | Process killed or crashed | Fails open; there is no watchdog. A panic in `hook_proc` or `mouse_proc` aborts the process (an `extern "system"` function can't unwind). If the bus thread dies, `CodeAccepted` is never processed, and only unplugging releases the hold. **V** | Y | Medium (known limit) |
| H8 | Fast User Switching, another session, RDP | Hooks are per desktop. Other sessions are unprotected; the RDP input path is untested (research §2). **W/?** | Y* | Low |
| H9 | Power throttling (window hidden in the tray, Efficiency mode) | The hook thread is TIME_CRITICAL inside a NORMAL-priority process with no power-throttling opt-out. EcoQoS can delay callbacks into timeouts, and enough timeouts remove the hook silently. **?** | Y* | Low |
| H10 | `release_masked` calls `SendInput` on the hook-owning thread (hook.rs:555-557) | This thread also services the LL callbacks for those injected events. If `SendInput` waits for LL dispatch, each event costs one timeout and counts toward silent removal. **?** | Y* | Low |

### 1.5 Mouse

| ID | Attacker / condition | What happens (evidence) | Leaks? | Sev |
|---|---|---|---|---|
| M1 | Mouse during NewDevice, KeyboardArrival or Manual holds | Not blocked (mod.rs:308-310). A composite device's mouse can move and click from when mouhid opens it until its mouse interface is processed. Journal: the mouse interface arrived about 11 ms after the keyboard interface. **V** | Y (tens of ms) | Low–Med |
| M2 | Mouse after code acceptance, or a known mouse | Free. With the OSK it can type injected keys, and no rule applies (R10). **V** | Y | High (via I1) |
| M3 | New mouse-only device | The mouse interface goes through `hold_keyboard` (watch.rs:164-186): keyboard **and** mouse blocked until the code is typed or the device is unplugged. Correct. But the takeover still says "The mouse is not blocked." (dock.rs:389), the README says "the mouse is never blocked", and the lead text calls it a keyboard (dock.rs:252). **V** | N | Info (wrong text) |
| M4 | `WH_MOUSE_LL` coverage | Returning 1 drops moves, buttons, wheel, horizontal wheel and X-buttons, injected ones included (hook.rs:479-483 ignores the flag). Raw input is suppressed with it. Touch and pen are probably not covered (I11). **V/?** | N / Y* | — |
| M5 | **Held keyboard + blocked mouse + hidden window** (`--tray` autostart, or "close to tray") | The takeover, the tray state and the alarm all live in `App::update` (ui/mod.rs:333-358). eframe calls `update` only on `RedrawRequested` (eframe `native/run.rs:305`), which a hidden window probably never receives (**?**). The code is shown only in the takeover. The mouse is blocked, so the tray icon can't be clicked. Ways out: <ul><li>unplug the device; the user's own keyboard is held again on replug (`forget_baseline`, not trusted);</li><li>Ctrl+Alt+Del → Task Manager (admins only);</li><li>sign out.</li></ul> A desktop PC with one serial-less USB keyboard and autostart is held at **every boot**. **V/?** | Lockout | High |
| M6 | R1/R3 false positive | 3-minute threat hold, mouse blocked, Windows locked, no release path. **V** | Temporary lockout | Medium |

### 1.6 Unlock code

| ID | Attacker / condition | What happens (evidence) | Leaks? | Sev |
|---|---|---|---|---|
| C1 | BadUSB guesses the code | 3 wrong attempts void the code and lock (hook.rs:362-370, bus.rs:242-250). The code is 6 digits from the system CSPRNG with rejection sampling (mod.rs:511-529). Odds are about 3 in 900,000 per code. **V** | N | — |
| C2 | Re-enumeration resets the miss counter and the cap | `hold_keyboard` rotates the code and resets `code_misses` (mod.rs:324-347), and `announce(NewKeyboard)` pushes the cap out (watch.rs:177). A device that re-enumerates more often than every 180 s, after 2 guesses each time, never triggers exhaustion or the cap lock. That still means about 2 guesses per second. **V** | N (practical) | Low |
| C3 | Digit spam | BadUSB digits ≥ 30 ms apart interleave with the user's and burn attempts (lock plus new code). Digits < 30 ms apart reset the entry (hook.rs:340-345). The user can't enter the code until they unplug. **V** | DoS | Low |
| C4 | Code visibility | The code appears only in the takeover (dock.rs:315-347). It never appears with a hidden window (M5), or when a hold started without a threat event and never got one (the tested build's instant-cap bug, §0.3). Screen sharing exposes it; injected digits are rejected, so a remote viewer can't use it (good). **V** | — | Medium |
| C5 | Esc / Backspace | Esc clears (hook.rs:333-337). Backspace is silently ignored, and so is the numpad with NumLock off. **V** | — | Info |
| C6 | Code rotates between typing and acceptance | `accept_code` rejects a code that is no longer current (mod.rs:352-363). Correct. **V** | N | — |
| C7 | Persistent versus session trust | `has_unique_serial` reads the hub-attached device node (cfg.rs:366-368), which is the right node. Weaknesses: see I5 (uniqueness never checked) and I6 (decision made late on the bus thread). **V** | — | see I5/I6 |
| C8 | `drop_session_trust` key | The key is the trusted HID child instance, which matches what was trusted. Removals are skipped while disarmed (I6). **V** | — | see I6 |

### 1.7 Stuck keys and the mask

| ID | Attacker / condition | What happens (evidence) | Leaks? | Sev |
|---|---|---|---|---|
| K1 | Win or Alt delivered before a hold | The real up is swallowed. VK 0xE8 down/up plus the key-up are injected with `MASK_MAGIC` (hook.rs:306-312, 623-630) and pass the hook first (hook.rs:278-280), the same technique as AutoHotkey's menu mask key. Start and the menu bar are suppressed. LWin and RAlt are injected without `KEYEVENTF_EXTENDEDKEY` and with scan code 0, so VMs, RDP clients and games that track scan codes can see a stuck key. **V/W** | N | Low |
| K2 | Abusing `MASK_MAGIC` | Any process can tag `SendInput` with it to pass a hold, but that already needs code execution. Hardware can't set `LLKHF_INJECTED`. **V** | N | Info |
| K3 | Shift/Ctrl delivered before a hold; the user holding a key when a hold starts | The up passes through (`Some(false)`). Correct. Auto-repeat downs during the hold are blocked and captured, so the user's own held key shows up as captured. **V** | N | Info |
| K4 | R3 key-up hit | See R8. | — | Low–Med |
| K5 | Generic VKs 0x10/0x11/0x12 | LL hooks always deliver the left/right-specific VKs, so those match arms never run. **W** | — | Info |

### 1.8 UI and escape gating

| ID | Attacker / condition | What happens (evidence) | Leaks? | Sev |
|---|---|---|---|---|
| U1 | Mouse clicks during non-threat holds, or with nothing held (e.g. a trusted BadUSB mouse) | **Master switch:** gated only by `keyboard_held` (rail.rs:47-54) plus `release_locked`. **Settings drawer:** no gating at all, and changes apply live (settings_view.rs:99-101 → settings.rs:135-148). A click can turn off `typing_guard`, `block_known_keyboards`, `lock_on_burst` and `alert_window`, drop settle to 3 s, and persist `start_armed` off. **Tray menu:** fully populated unless `STATE==Danger` (tray.rs:219-236). **Gate toggle** (rail.rs:177-180): raises UAC, which the BadUSB can answer on the secure desktop. **V** | Y* | Medium |
| U2 | While a keyboard is held or a threat runs | The mouse is blocked, so nothing is clickable. The engine also refuses disarm, release and quit (mod.rs:649-659, 678-686; ui/mod.rs:178-185, 360-368). Correct. **V** | N | — |
| U3 | Takeover coverage | It is the app window raised AlwaysOnTop with a centred panel. It is not fullscreen and not on every monitor, and the title bar stays interactive (the takeover rect starts below `TITLE_H`, ui/mod.rs:387). `SetForegroundWindow` can be refused, so it may only flash. **V/W** | — | Low |
| U4 | Tray state when started with `--tray` | `tray::set_state` is called only from `update()` (ui/mod.rs:334-339), and STATE starts at `Off`. The menu then offers "Turn shield on" while the shield is armed, and a click queued now runs `CMD_TOGGLE_ARM` later, which disarms. **V** | Y* | Low |
| U5 | Alt+F4, close, minimize | Keys are blocked during holds, and close is gated by `release_locked`. "Close to tray" hides the window, which triggers M5. **V** | — | Low |

### 1.9 Logging and visibility

| ID | Condition | What happens (evidence) | Sev |
|---|---|---|---|
| L1 | "The GUI release build doesn't write the journal; the probe does" | **Both write. They write to different folders that have the same name** (§6). | High (diagnosis) |
| L2 | Journal error handling | `.ok()` on open, `let _ = writeln!`, `let _ = out.flush()` (bus.rs:32, 36, 42). Errors are swallowed, the handle is cached all day, and there is no PID, exe path, build or session ID in the lines. You can't tell which process wrote what. **V** | Low–Med |
| L3 | **Captured keys disappear after the device leaves** | Only one slot exists: `last_hold` (state.rs:372-403). The next hold of any kind overwrites it, including the user re-plugging their own mouse. In the journal: the 3042-key capture (01:55:43) was replaced by the 3002-key one (01:57:42), which was replaced by an empty G502 hold at 02:06:59. The toast then says "Looks clean · Nothing tried to type". Captures are never journalled, so they're gone. **V** | Medium |
| L4 | **The capture strip shows only the tail** | `tokens_strip` lays out right-aligned and stops when it runs off the left edge (dock.rs:93-121). With 3000 keys, the opening `WIN+R …` is never visible; only "Copy keys" reveals it. **V** | Medium |
| L5 | A new `BlockStart` arrives before the bus emitted `BlockEnd` for an expired hold (≤ 100 ms) | `Model.hold` is overwritten without moving to `last_hold` (state.rs:356), and the bus resets `episode_keys` (bus.rs:196-200). That capture is lost. **V** | Low |
| L6 | Keys enqueued between `block_for` and the `BlockStart` send | The hold and its event are two separate steps (watch.rs:147-156, 258-264), so Key events can reach the UI while `hold` is None. They're dropped from the capture (state.rs:404-409). **V** | Low |
| L7 | Slipped keys | They're stored in `Hold.slipped` but never rendered; they appear only in a clipped timeline row (state.rs:426-435). **V** | Low |
| L8 | `KeyboardGone` | It clears `takeover` immediately (state.rs:451-456), so the live capture vanishes. The toast's `show_keys` flag is never read. **V** | Low |
| L9 | Holds made at arm are anonymous | `held_keyboard` is set only on an `Iface` arrival (state.rs:331-333). Removal events with `usb_root: None` are ignored by the UI (state.rs:303). The takeover can't name the held device, which is what happened with the G502. **V** | Medium |
| L10 | The user's own typing is captured | Every blocked key is decoded on screen and copyable (hook.rs:317-318; dock.rs:176-178). A password typed during a hold shows in plain text in the takeover, and on any screen share. **V** | Medium (privacy) |

---

## 2. Holes, prioritized, with fixes

1. **The unlock code trusts every attached device, typed from any keyboard (I1, I2, M2, R10).** This is the path the user hit.
   - Separate *release* from *trust*.
   - Issue one code per held device, shown next to that device's VID:PID, strings, interface list and risk. Release only that device.
   - **Attribute the digits.** While a code is pending:
     - In the LL hook, pass only hardware digit keys, and only when `GetForegroundWindow()` is our takeover window; block everything else as now.
     - Read the passed digits with Raw Input (`RIDEV_INPUTSINK`) in a separate helper process (winit already owns raw keyboard input in the GUI process).
     - Accept a code only if `hDevice` maps to the held device's HID interface. A BadUSB can't read the screen; the user's own keyboard can't release the stranger.
   - Never persist trust from a code for: devices with no strings, attack-platform IDs (§6 of the research), or keyboard+storage/network/CDC composites. Persist only from Settings, with an explicit "I own this" step.
   - Change the copy to: *"This code lets the NEW device type. If you didn't just plug in a keyboard, unplug it."*
2. **UIPI bypass: Ctrl+Alt+Del → elevated Task Manager, and elevated windows during non-threat holds (H1, H2, H3).**
   - Run `SetWinEventHook(EVENT_SYSTEM_FOREGROUND, EVENT_SYSTEM_DESKTOPSWITCH)` on the watch thread.
   - While `blocking()` is true for **any** reason, call `LockWorkStation` immediately whenever the foreground becomes elevated or the input desktop isn't ours.
   - Drop the once-per-episode `elevated_locked` flag, and exempt this path from the 5 s rate limit.
   - Also lock on any USB enumeration while the foreground is already elevated.
   - Longer term: an installed `uiAccess=true` build (signed, in Program Files), or an elevated core, so the hook actually sees input to elevated windows. Add a posture check that recommends a standard account, Administrator protection, or `ConsentPromptBehaviorAdmin=1`, which make Task Manager ask for credentials.
3. **Hidden-window lockout and the invisible code (M5, C4, U4, L9).**
   - Raise the takeover from the engine, not from `App::update`: call `tray::show_main()` (thread-safe) from watch.rs or the bus the moment a threat or held-device hold starts.
   - Set the tray state from the bus.
   - Make sure every held state produces a threat event for the UI, including the "`block_for` returned None" path.
   - Name devices held at arm.
   - Add a first-run "these are my keyboards" step so the user's own serial-less keyboard isn't held at every boot. Store trust as VID/PID + port path + descriptor hash, with a warning.
4. **Timing rules only stop naive payloads (T4, T6, R2, R3, T8).** Treat them as a tripwire and add cheap, specific blocks.
   - **Probation:** for N minutes after any device arrival or trust, block Win/Ctrl/Alt chords whose modifier went down < 50 ms earlier, block lone-Win → type → Enter, and fire R3 when ≥ 3 of the first 6 dwells are < 15 ms.
   - **Per-device timing:** use Raw Input attribution for *passed* keys (research §4). That separates keyboards (fewer false positives) and lets you re-hold the offending device after its first violation.
   - Accept in the README that a careful human-paced payload from a trusted device will pass.
5. **Cloning a persistently trusted identity (I5, I4).**
   - Bind trust to VID, PID, serial, port location path, the interface/collection layout, a hash of the HID report descriptor, and the product/manufacturer strings. On arrival, compare them all; any mismatch means treat as new.
   - Treat static or duplicate serials as not unique: `0`, repeated characters, the attack-platform list, or a serial seen on more than one device.
   - Check `is_internal` on arrival too, and never keep a serial-less "internal" baseline entry across unplug.
6. **Hook lifecycle and liveness (H5, H6, H10).**
   - Keep the hook handles thread-local and unhook only your own; compare-and-swap `HOOK_TID`.
   - On a failed self-test, respawn a fresh thread.
   - Run self-tests during holds too (the F24 is swallowed anyway).
   - Check `SendInput`'s return value: 0 means "could not inject", not "hook dead".
   - Add the raw-input liveness cross-check.
   - Test the mouse hook with a tagged zero-move injection.
   - If the hook is confirmed dead while a device is held, `LockWorkStation`.
   - Move `release_masked` off the hook thread.
7. **Stale modifier state blinds R0 (R4).**
   - Set `mod_down = t` on every non-repeat down; repeats are already detected through `down_at`.
   - Clear `mod_down` and `down_at` on `WTS_SESSION_LOCK`/`UNLOCK` and on desktop switches.
   - In the hook, check `GetAsyncKeyState(vk) & 0x8000` before trusting an old timestamp.
8. **Arrival ordering (T1).**
   - In `on_instance`, do the prefix check and `block_for` first, and parse, insert into the map and send afterwards.
   - Also treat `CM_NOTIFY_ACTION_DEVICEINSTANCESTARTED` as a trigger.
   - Add `GIDC_ARRIVAL` from the raw-input helper.
   - Measure with a 0 ms Pico payload.
9. **Input classes that are not USB keyboards (I9, I11, I12).**
   - Treat Bluetooth HID (parents under `BTHENUM`/`BTHLEDEVICE`, `HID\{00001124…}` / `HID\{00001812…}`) as attack surface.
   - On any new HID top-level collection, read `HidP_GetCaps`. Hold on Keyboard, Mouse/Pointer, System Control, Digitizer (0x0D) and Consumer (0x0C) usages.
   - The LL hook can't block touch, so lock when a digitizer arrives.
10. **Clicks that loosen protection (U1, T2).**
    - Gate every loosening action: disarm, Quit, typing guard off, known-keyboard hold off, lock-on-rule off, lower settle, alert window off, `start_armed` off, gate disable.
    - Condition 1: no hold of any kind active, and none in the last 30 s.
    - Condition 2: a keyboard confirmation (type a short on-screen code with hardware keys), so a mouse alone can't loosen anything.
    - Block the mouse during NewDevice holds for the first ~2 s, until the device's interface set is known.
11. **LockWorkStation sends the attacker's keystrokes to LogonUI (H4).**
    - The hold already blocks everything, so lock only where UIPI or the secure desktop gives exposure.
    - For the cap and R1–R3, keep the hold instead of locking, or lock only after confirming the device has gone quiet for N seconds.
12. **False positives that will get the shield turned off (R5, R6, R7, M6).**
    - **R0:** exempt the Copilot sequence (LWin+LShift+F23) and F13–F24 as the target key; limit the target to dangerous keys (R, X, E, S, D, Esc, Enter, Tab, F4) or to the probation window.
    - **R1:** ignore downs that arrive while 2 or more keys are already held (gaming chords).
    - **R3:** ignore `VK_VOLUME_*`, media keys and F13–F24.
    - Give typing-rule holds a release path (hardware-key confirmation).
13. **Stuck keys (R8, K1).**
    - On an R3 hit during a key-up, still clear `delivered`, and replay a masked up for Win/Alt.
    - Inject LWin/RWin/RAlt with `KEYEVENTF_EXTENDEDKEY` and the real scan code.
14. **Visibility (L3–L10).**
    - Keep a ring of the last N holds in memory.
    - Show the *head* of the capture (the first chords and the first 200 characters) with chords highlighted.
    - Render the slipped keys in the strip.
    - Keep the takeover up until the user dismisses it.
    - Mask plain text from the user's own typing by default: show chords and counts, reveal on request.
    - Add PID, exe path, build ID and session ID to the journal, report journal errors as a Note, and reopen the file on error.
15. **Session trust kept while disarmed (I6).** Process removals whether or not the shield is armed. Decide session versus persistent trust in the hook→bus path *before* inserting, and drop the ID if the device is already gone.

---

## 3. Harmless acceptance tests

All payloads open Notepad, type a marker or move the mouse. Marker format: `NSB-Txx`.

**Setup:**
- Run the **current build**, launched from Explorer: double-click `target\…\release\notsobadusb.exe` after a fresh `cargo build --release`, and quit the old PID first.
- Keep `%LOCALAPPDATA%\notsobadUSB\logs` open from Explorer, not from Claude's terminal (§6).
- "Trusted Flipper" means: plug it in, type the code, run the payload.
- `HOLD`/`RELEASE` with letters needs a firmware whose `HOLD` accepts characters. Otherwise use a Pico running CircuitPython.

| Test | Proves fix | Setup / payload | Expected now | Pass after fix |
|---|---|---|---|---|
| T-01 | R1 single-report chord (sanity) | Trusted Flipper: `DELAY 2000` / `GUI r` / `DELAY 800` / `STRING notepad` / `ENTER` / `DELAY 1500` / `STRING NSB-T01` | Run never opens; `TYPING_RULE Chord`; 15 s hold | Same |
| T-02 | #4 split-report chord | Trusted Flipper: `DELAY 2000` / `HOLD GUI` / `DELAY 10` / `STRING r` / `RELEASE GUI` / `DELAY 800` / `STRING notepad` / `ENTER` | Run opens. R3 then catches the stock-dwell string, leaving `notepa` | Run never opens |
| T-03 | #4 lone Win | Trusted Flipper: `DELAY 2000` / `GUI` / `DELAY 700` / `STRING notepad` / `DELAY 150` / `ENTER` / `DELAY 1500` / `STRING NSB-T03` | Notepad opens; `NSB-T0` lands, then R3 locks | Notepad never opens |
| T-04 | #4 human-paced | Trusted Flipper. Chord: `HOLD GUI`, `DELAY 10`, `STRING r`, `RELEASE GUI`, `DELAY 900`. Then for each character of `notepad`: `HOLD <c>`, `DELAY 40`, `RELEASE <c>`, `DELAY 170`. Then `HOLD ENTER`, `DELAY 40`, `RELEASE ENTER`, `DELAY 1500`, and the same per-character pattern for `NSB04` | Notepad opens and shows `NSB04` | Nothing lands, or the device is re-held at the first chord |
| T-05 | #1 code from the wrong keyboard | Open Notepad yourself. Plug the Flipper; while held, type the code **on the laptop keyboard**; then run the T-04 pattern typing `NSB05` (no chord) | `NSB05` lands (`KEYBOARDS_TRUSTED` or the "trusted until unplugged" note) | Code refused ("type it on the new device"), or release with no trust; nothing lands |
| T-06 | #1 one code, many devices | Plug a spare USB keyboard (held) and the Flipper (held); type the one code shown; run T-05 | Both trusted; `NSB05` lands | Each device has its own code; the Flipper stays held |
| T-07 | #2 Ctrl+Alt+Del → Task Manager | Admin account, Flipper **held**: `DELAY 3000` / `CTRL-ALT DELETE` / `DELAY 2000` / `DOWN` ×4 (Task Manager on the Win11 security screen; adjust for your build) / `ENTER`. Stop there. | Task Manager opens while the device is held; the lock arrives at most once per episode, possibly late | Workstation locks on the desktop switch or the elevated foreground, before Task Manager can take keys; locks again every time |
| T-07b | #2 elevated window while held | Open Notepad **as administrator** and keep it in front. Flipper held: `DELAY 3000` plus the T-04 per-character pattern for `NSB07` | Characters land until the one lock; after you unlock, more land with no further lock | Lock before the first character; every time |
| T-08 | #2 elevated window during the settle | Elevated Notepad in front; plug a *trusted* Flipper whose payload starts immediately with the T-04 pattern for `NSB08` | Lands | Lock or block |
| T-09 | #8 arrival race | Open Notepad. Flipper: select the script and press Run before plugging in (it starts about 1.5 s after connect): `STRING NSB-T09`. For a true 0 ms test use a Pico that types at boot. | 0 characters (measure; no `KEYS_SLIPPED`) | 0 characters, with a QPC latency line in the journal |
| T-10 | #10 mouse during the settle | Firmware with BadUSB mouse commands. A *trusted* or known device re-plugged runs `MOUSEMOVE 300 0` ×5 in its first second (or a Pico mouse script) | Cursor moves during `KeyboardArrival` | Cursor frozen for the first ~2 s, or until the device is classified |
| T-11 | Mouse hold (sanity) | New Flipper with a mouse payload (`MOUSEMOVE 300 0` loop) | Cursor frozen until the code is typed or the device unplugged; takeover says the mouse **is** blocked (after the text fix) | Same, with correct text |
| T-12 | #3 hidden window | Start with `notsobadusb.exe --tray` (or close to the tray), then plug the Flipper | Probably no takeover; keyboard and mouse dead; tray icon unchanged; recovery only by unplugging | Takeover with the device name and code within 1 s; tray turns red |
| T-13 | #7 stale modifier | Press Win+L, unlock with the password, and don't press Win again. Run T-01 with a trusted Flipper | R0 misses; Run opens | Blocked |
| T-14 | #12 false positives | Press the Copilot key; mash W+A+Shift+Space together; press Fn+Volume Up 6 times | 15 s hold; 3-minute hold plus lock; possibly a 3-minute hold | No hold |
| T-15 | #13 stuck Shift | Trusted Flipper: `STRING AAAAAA` (stock dwell). After the hold ends, type `test` on the laptop keyboard | May produce `TEST` or shortcuts (Shift stuck) | Lowercase `test` |
| T-16 | #14 capture history | Held Flipper: `GUI r`, `DELAY 500`, a 300-character `STRING`. Unplug it, then plug a USB stick and wait 20 s | Capture replaced by "nothing typed"; while it was visible, only the tail showed | Both holds listed; the Flipper's begins with `WIN+R` |
| T-17 | #6 re-arm race | Toggle the master switch 20 times while typing; after each arm, read the self-test result and plug a held Flipper | Occasional `SELFTEST_FAILED` after re-arm (seen in the journal) | Always `SELFTEST_OK`; the Flipper is always held |
| T-18 | #15 session trust while disarmed | Trust a serial-less Flipper (session trust), disarm, unplug it, plug it back in, arm | Not held at arm | Held |
| T-19 | #9 Bluetooth | Pair an ESP32 BLE keyboard (or a Flipper build with Bad KB) and run the T-04 pattern for `NSB19` | No hold; lands | Held |
| T-20 | #11 lock feeds LogonUI | Held Flipper with a long `STRING` running when the cap or a rule locks | Text reaches the password box (wrong password counts) | No lock while the device is still typing; hold only |

---

## 4. What holds up

- **The NewKeyboard hold held in every real session.** That's 3042 and 3002 keys blocked with nothing slipped. The early `DEVICEINSTANCEENUMERATED` signal led the keyboard interface by 52–61 ms on this PC. **V**
- **The current tree fixes the instant-cap ordering.** `block_for(NewKeyboard)` runs before `hold_keyboard` (watch.rs:174-178, mod.rs:633-642), and the bus ignores a zero deadline (bus.rs:260). **V**
- **The code logic is sound.** It comes from the CSPRNG with rejection sampling, is bound to the held set, rejects stale codes, ignores injected digits and has a 3-strike void. **V**
- **The mouse block now really drops all mouse input** while a device is held or a threat runs. **V**
- **No click can release a held device or a threat.** Engine-side gating covers disarm, release and quit. **V**

## 5. Measure before building on these assumptions

1. The time between `DEVICEINSTANCEENUMERATED` and the first deliverable keystroke, with a 0 ms Pico, idle and under CPU load. Also whether `ENUMERATED` fires on every re-plug or only `STARTED` does.
2. Whether eframe 0.32 calls `update()` for a window hidden with `Visible(false)` on Windows. If it doesn't, M5 is confirmed.
3. Whether touch or pen input reaches `WH_MOUSE_LL`.
4. Whether `LowLevelKeyboardProc` is called for input to an elevated foreground window when the hook process runs at medium integrity. This is the basis of H1/H2; the self-test's `elevated_fg` path assumes it isn't.
5. Why `SendInput` self-tests failed right after re-arm and right after holds. Log the return value and `GetLastError`.
6. The real LWin→R gap for a single-report chord with other LL hooks installed (G HUB, PowerToys), to justify `CHORD_US`.

---

## 6. Journal diagnosis: two folders with one name

- The running GUI holds an open handle to `…\AppData\Local\notsobadUSB\logs\notsobadusb-2026-12-15.jsonl`. NT path: `\Device\HarddiskVolume3\Users\<user>\AppData\Local\notsobadUSB\…`. File ID `0x004E00000010C47D`, 43,143 bytes. Its first line is `01:53:16.992 DEVNOTIFY_REGISTERED`, and it contains every Flipper session in §0.
- The same path opened from Claude's tools resolves to a *different* file: `\Device\HarddiskVolume3\Users\<user>\AppData\Local\Packages\Claude_pzs8sxrjxfjjc\LocalCache\Local\notsobadUSB\logs\…`, file ID `0x0047000000080EB7`, 3,356 bytes. It contains only the probe runs (01:32, 01:58) and the 01:41 instance that never armed.
- **Cause:** the Claude desktop app is an MSIX-packaged app. Processes started from its terminal or tools inherit the package context, and Windows redirects their writes to `%LOCALAPPDATA%` into the package's `LocalCache`.
  - The probe, and any `cargo run` started there, write to the virtualized copy.
  - The GUI launched from Explorer writes to the real folder.
  - Anyone reading the logs from inside Claude sees only the sandboxed file, so "the GUI doesn't write" is a viewing artifact.
  - `Journal`, `data_dir()` and the way `App` starts the engine are not at fault: the code paths are identical (bus.rs:22-38, win.rs:177-190, main.rs:55-58, ui/mod.rs:66-69).
- **Side effect for testing:** the same split applies to `settings.ini` and the trusted list. A GUI started from Claude's terminal and one started from Explorer have different trust and settings. Always test the Explorer-launched build, and say which one a log came from. Fix #14 adds PID and exe path to the journal for that reason.
- **Why captures vanish after a disconnect:** L3 and L4 in §1.9.
