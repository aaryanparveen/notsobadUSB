# goodUSB: BadUSB defense state of the art and shield safety review

*2026-12-15. Target stack: Rust (`windows-sys`, egui). Reviewed: `D:\bsides\tools\usb_shield.ps1` and its log. Confidence: H = I read it in a primary source; M = secondary source; L = inference.*

## 0. What the prototype and its log already show

- **The baseline whitelists attack hardware.** `Get-PnpDevice` without `-PresentOnly` returns devices "whether they are present or not" ([MS](https://learn.microsoft.com/en-us/powershell/module/pnpdevice/get-pnpdevice)). The 442-entry baseline therefore includes devices that are not plugged in: an ESP32-S2 composite (`USB\VID_303A&PID_0002\0`, static serial), two Flipper Zeros (`0483:5740`) and an STM32 DFU device. If any of them is replugged, every interface already in the baseline is skipped. "New" must mean *arrived after start*.
- **A flash drive locked the user out.** On 2026-12-12 a generic flash drive (VID `346D` "VendorCo", [usb-ids](https://usb-ids.gowdy.us/read/UD/346d)) with no HID interface was plugged in. The log shows 61 human keystrokes blocked over 82 s:
  - blocking starts 17 s *before* the drive's first arrival event and continues about 50 s past the 15 s window;
  - there are no `BLOCK_START`/`BLOCK_END` lines;
  - the user repeatedly hit CapsLock, Alt+Tab and Esc.

  The code as written can't produce this. `Flush()` clears its buffer *before* writing, so one I/O exception drops a whole batch of lines. The other explanations are a second instance writing to the same log, or the log coming from different code.
- **The hook can stall.** It shares a thread with `WndProc`, file I/O and `Console.WriteLine`. Selecting text in the console (QuickEdit) blocks writes, which makes the hook time out and Windows silently remove it (§3).
- **The log contains a real Backspace auto-repeat:** 8 key-downs about 31 ms apart with no key-up. A naive 30–50 ms rule would call that an attack.
- **The self-test probe is identified only as "injected F24".** Tag it with a `dwExtraInfo` magic value instead.

## 1. Existing defenses

| Defense | How it works | Weak points | What goodUSB (non-admin) can borrow |
|---|---|---|---|
| **UKIP** ([ukip.py](https://github.com/google/ukip/blob/master/src/ukip.py), Linux, root) | Per-device ring of 5 key-downs. Fires if all 4 gaps are ≤ 50000 µs, i.e. 50 ms (L57, L63, L529). Monitor mode logs only; hardening mode detaches the device's drivers. Allowlist maps vid:pid to any, none, or a character set. | Slow or jittered payloads; ≤ 4 keys are never judged; the first 5 keys always land | Consecutive-gap rule, key-down only, per-device character sets, monitor-then-enforce rollout |
| **DuckHunt** ([repo](https://github.com/pmsosa/duckhunt), user) | Low-level (LL) hook. Fires when the mean of the last 25 gaps is < 30 ms (uses `event.Time`). Paranoid policy needs a password to unlock. Window-title blacklist. Lets injected keys through. | A mean reacts slowly; auto-repeat is counted; title blacklist is trivial to dodge | Pass-through for injected keys, password unlock, extra suspicion when a shell is in front (by process, not title) |
| **Beamgun** ([repo](https://github.com/JLospinoso/beamgun), C#, user) | WMI `WITHIN 1` poll on `Win32_Keyboard`, then `LockWorkStation`, steals focus every 10 ms, disables the NIC (needs admin) | About 1 s polling race | `LockWorkStation` as the escalation. Avoid WMI. |
| **Kaspersky BadUSB Prevention** ([docs](https://support.kaspersky.com/help/KESWin/14.1/en-US/176739.htm), kernel) | Each new keyboard must type an on-screen code. 1–10 attempts, then blocked 1–180 min. Remembers VID/PID+port. Can forbid the on-screen keyboard (OSK). | VID/PID+port can be cloned | **The challenge model (§8)** |
| **USBGuard** ([rules](https://usbguard.github.io/documentation/rule-language.html), Linux, root) | `authorized_default=none`, so no driver binds until a rule allows the device. Rules match on id, serial, hash, port and interface set, e.g. `reject with-interface all-of { 08:*:* 03:00:* }` | Descriptors can be cloned; keyboards usually must be allowed | Risk rules over the interface set; identity = VID/PID+serial+port+interfaces |
| **GoodUSB** ([ACSAC'15](https://www.cise.ufl.edu/~butler/pubs/acsac15.pdf), patched kernel) | User states what the device is; only matching drivers bind. Security picture against spoofed prompts. Suspicious devices go to a HoneyUSB VM. | Needs a kernel patch | "What did you plug in?" prompt with an anti-spoof element |
| **USBFilter** ([Sec'16](https://www.cise.ufl.edu/~butler/pubs/sec16.pdf)) / **Cinch** ([Sec'16](https://arxiv.org/abs/1506.01449)) | Per-packet kernel firewall / virtualization isolation | Kernel or hypervisor needed | Concepts only |
| **USBlock** ([DIMVA'18](https://publications.sba-research.org/publications/201806%20-%20SNeuner%20-%20USBlock.pdf), kernel) | Fires on 3 consecutive gaps < 20 ms. Injectors ≈ 6 ms median. Humans: median 100–200 ms, under 1% of gaps < 20 ms, never 3 in a row. | YubiKey is a false positive | Evidence-based thresholds |
| **USBeSafe** ([RAID'19](https://files.usenix.org/s3fs-public/cdn/raid2019-kharraz_0.pdf)) | One-class SVM on inter-arrival, payload and **time since enumeration**. TPR 95.7%, FPR 0.21%. | Linux-only USB traffic capture | Time since enumeration as a feature |
| **Device Installation GPO** ([MS](https://learn.microsoft.com/en-us/windows/client-management/client-tools/manage-device-installation-with-group-policy), admin) | Deny by class, ID or instance. Layered order: instance > ID > class. | Denying the keyboard class blocks every new keyboard; IDs can be cloned | Advice for managed fleets |
| **MDE Device Control** ([MS](https://learn.microsoft.com/en-us/defender-endpoint/device-control-overview)) | Removable media, WPD, CD/DVD, printers | **Doesn't cover HID keyboards** | None |
| **Administrator protection** ([MS](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/administrator-protection/)) | KB5120998, Win11 incl. Home. Off by default; on in the Oct-2026 security baseline. Every elevation needs Windows Hello or credentials. Project Zero's UIAccess bypasses are fixed ([P0](https://projectzero.google/2026/02/windows-administrator-protection.html)). | Payloads running as the user are unaffected | Recommend it: it kills the `Ctrl+Shift+Enter` → `Alt+Y` elevation trick |

Newer work and other platforms:
- QUACK! ([arXiv 2604.15845](https://arxiv.org/abs/2604.15845)) classifies on hold and flight times.
- GNOME's usb-protection auto-allows HID-only devices ([commit](https://lists.gnome.org/archives/commits-list/2020-September/msg01224.html)), so it is not a BadUSB defense.
- macOS on Apple silicon asks before allowing new accessories ([Apple](https://support.apple.com/102282)).

## 2. Keystroke-timing heuristics

**Existing thresholds:**
- UKIP: 4 consecutive gaps ≤ 50 ms; ignores repeats.
- DuckHunt: mean of 25 gaps < 30 ms; counts repeats.
- USBlock: 3 gaps < 20 ms.
- Ducky jitter: off by default, maximum 20 ms.
- Fast typists roll over on 40–70% of keystrokes ([CHI'18](https://userinterfaces.aalto.fi/136Mkeystrokes/)), so a single near-zero gap means nothing.

**Clock.** `KBDLLHOOKSTRUCT.time` is the `GetMessageTime` value ([MS](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-kbdllhookstruct)), with 10–16 ms resolution ([MS](https://learn.microsoft.com/en-us/windows/win32/api/sysinfoapi/nf-sysinfoapi-gettickcount)). That breaks 20–30 ms rules. Stamp each event with `QueryPerformanceCounter` inside the callback.

**Recommended defaults.** Count hardware key-downs only, and drop auto-repeats (a key-down for a VK already held). Run in monitor mode first.

| Rule | Fires when | Response |
|---|---|---|
| R1 burst | 5 consecutive gaps ≤ 20 ms | Re-block, `LockWorkStation`, alert |
| R2 robotic | 15 consecutive gaps ≤ 40 ms with coefficient of variation < 0.3 | Re-block, `LockWorkStation`, alert |
| R3 dwell | 6 consecutive keys held < 15 ms, key-down to key-up (L: injectors release within about one poll interval; validate) | Re-block, `LockWorkStation`, alert |
| R4 | First hardware keys arrive < 5 s after a new keyboard appears | Raises risk |

**False positives:**
- **Software that injects keys** (KeePass auto-type, AutoHotkey, OSK, IME `VK_PACKET`). These carry `LLKHF_INJECTED`, which a USB device cannot set. Let them through outside quarantine.
- **RDP.** Whether RDP input carries the injected flag is unverified; test it.
- **Real HID keyboards that type fast** (barcode scanners, YubiKey OTP with VID `1050`, macro pads). Allowlist them per device using raw-input attribution (§4).

## 3. WH_KEYBOARD_LL safety

**Timeout and silent removal:**
- The limit is `LowLevelHooksTimeout`, capped at 1000 ms since Windows 10 1709.
- On timeout the event passes through, and on Windows 7+ "the hook is silently removed… no way for the application to know" ([MS](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc)).
- Windows tolerates 10 timeouts and unhooks on the 11th ([MS blog](https://learn.microsoft.com/en-us/archive/blogs/alejacma/global-hooks-getting-lost-on-windows-7), [AHK](https://www.autohotkey.com/docs/v2/lib/InstallKeybdHook.htm)).
- So every stall leaks a key, and repeated stalls blind the shield permanently.

**Detecting removal.** There is no API for it.
- **Passive check (my proposal).** The raw input thread calls the LL hooks *before* it delivers the event ([Chen](https://devblogs.microsoft.com/oldnewthing/20140213-00/?p=1773)). So every hardware keyboard `WM_INPUT` our raw-input sink receives must follow a hook call by a few ms. If raw input sees keys the hook didn't, the hook is dead. UIPI blinds both paths equally, so it won't false-alarm there.
- **Active probe.** `SendInput` a key tagged in `dwExtraInfo` and check the hook sees it. Injected keys reset the idle timer; that's how Caffeine keeps PCs awake ([Caffeine](https://wa2l-wintools.sourceforge.net/html/man1/caffeine.1.html)). Never probe on a timer while the user is idle.

**Reinstalling:**
- Reinstall on a **fresh thread**: hooks have thread affinity ([Chen](https://devblogs.microsoft.com/oldnewthing/20150514-00/?p=45601)), and re-hooking from the same app didn't recover ([MS blog](https://learn.microsoft.com/en-us/archive/blogs/alejacma/global-hooks-getting-lost-on-windows-7)).
- Also reinstall on every device arrival. A newly installed hook takes precedence over earlier ones ([AHK](https://www.autohotkey.com/docs/v2/lib/InstallKeybdHook.htm)).

**Thread.** The hook runs on the installing thread, which "must have a message loop". Microsoft recommends a dedicated thread that hands work off ([MS](https://learn.microsoft.com/en-us/windows/win32/winmsg/lowlevelkeyboardproc)). In Rust:
1. Spawn a `std::thread`.
2. Call `SetThreadPriority(TIME_CRITICAL)`.
3. Call `SetWindowsHookExW(WH_KEYBOARD_LL, proc, GetModuleHandleW(null), 0)`.
4. Run a `GetMessageW` loop.

Never install the hook on the egui/winit thread, which can stall on present, vsync or GPU device loss.

**Callback budget (< 50 µs):**
- Read an atomic deadline and an atomic mode, take a QPC timestamp, push a fixed-size record into a preallocated SPSC ring (`rtrb`), return.
- No allocation, mutexes, I/O, `SendMessage` or logging.
- A panic across `extern "system"` aborts the process, and the hook then fails open.

**UIPI.** A non-elevated process "cannot spy on input intended for an elevated program" ([AHK FAQ](https://www.autohotkey.com/docs/v2/FAQ.htm)).
- When a device arrives, and on every `EVENT_SYSTEM_FOREGROUND` during quarantine, check whether the foreground process is elevated (`PROCESS_QUERY_LIMITED_INFORMATION` + `TokenElevation`). If it is, call `LockWorkStation`.
- Optional installed mode: a signed `uiAccess` exe in Program Files ([MS](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/user-account-control/settings-and-configuration)).

**Secure desktop / UAC.**
- Hooks cover only "the same desktop as the calling thread" ([MS](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexw)).
- The consent prompt accepts real HID input, so a BadUSB *can* press Alt+Y. Hak5's stock payload does `-Verb runAs` then `ALT y` ([Hak5](https://shop.hak5.org/blogs/usb-rubber-ducky/15-second-password-hack-mr-robot-style)).
- While quarantine is active, the keys needed to open that prompt (Win+R, Ctrl+Shift+Enter) are blocked. The exposure is the arrival race and anything after release.
- Reading the HKLM policy keys needs no admin, so goodUSB should check and advise on:
  - `ConsentPromptBehaviorAdmin=1` (ask for credentials) instead of the default 5;
  - Administrator protection;
  - a standard user account (`ConsentPromptBehaviorUser=3` asks for credentials);
  - `PromptOnSecureDesktop=1`.

**Lock screen.**
- Win+L and Ctrl+Alt+Del can't be blocked ([MS Q&A](https://learn.microsoft.com/en-us/answers/questions/1286619/blocking-windows-hotkeys-in-an-application)); they are guaranteed escapes.
- While locked, input goes to LogonUI on another desktop, where goodUSB can't see it. A BadUSB there can only guess passwords.

## 4. Raw Input verdict

- **Ordering.** LL hooks run first. A key swallowed by the LL hook produces **no `WM_INPUT` for any app**. Sources: Chen (above), and V. Blecha's CodeProject article "Combining Raw Input and keyboard Hook to selectively block input from multiple keyboards" (2014), which dropped LL hooks for exactly this reason. The site was unreachable; the article is corroborated by [Hackaday](https://hackaday.io/project/5364/log/16845). Raw-input registration doesn't affect LL hooks.
- **Attribution works for keys that pass.** `RAWINPUTHEADER.hDevice` identifies the keyboard ([Chen](https://devblogs.microsoft.com/oldnewthing/20160627-00/?p=93755)). `GetRawInputDeviceInfoW(RIDI_DEVICENAME)` then gives the interface path, which maps to the instance ID.
  - `RIDEV_INPUTSINK` needs an `hwndTarget`; a message-only window works.
  - `RIDEV_DEVNOTIFY` adds `GIDC_ARRIVAL` notifications ([MS](https://learn.microsoft.com/en-us/windows/win32/inputdev/wm-input-device-change)).
  - `hDevice==0` for SendInput is widely observed but undocumented ([MS](https://learn.microsoft.com/en-us/windows/win32/api/winuser/ns-winuser-rawinputheader)).
- **Blocking only the new keyboard from user mode: not feasible.** The LL hook must decide before `WM_INPUT` exists. The CodeProject trick works differently: it injects a non-LL `WH_KEYBOARD` hook DLL into every GUI process, where `WM_INPUT` arrives first, and eats the `WM_KEYDOWN`. That approach:
  - needs 32- and 64-bit DLLs injected everywhere, which AV treats as a keylogger;
  - misses elevated processes and Store apps ([MS](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-setwindowshookexw));
  - can't stop `RegisterHotKey` hotkeys such as Win+R or async key state;
  - matches keys to devices racily.

  Its Hackaday adopter cites "a number of flaws" and moved to a driver. Per-device blocking needs a filter driver (Interception), which needs admin.
- **Design:** block everything with the LL hook during quarantine. Use raw input for per-device timing after release, for the liveness check, and as an extra arrival trigger.
- **Process split.** Only "one window per raw input device class… within a process" can register ([MS](https://learn.microsoft.com/en-us/windows/win32/api/winuser/nf-winuser-registerrawinputdevices)). winit registers the keyboard itself ([winit](https://docs.rs/crate/winit/latest/source/src/platform_impl/windows/raw_input.rs)): `WhenFocused` uses DEVNOTIFY, `Always` adds INPUTSINK, `Never` uses RIDEV_REMOVE. Keep raw input out of the egui process.

## 5. Arrival race

**How fast real tools type:**

| Tool | Typing starts |
|---|---|
| Ducky Mk2 | Immediately ([Hak5](https://documentation.hak5.org/hak5-usb-rubber-ducky/tips-and-troubleshooting/tips.md)). With `DETECT_READY`, as soon as Windows echoes the Caps LED: **25 ms** on Win10 ([Hak5](https://shop.hak5.org/blogs/usb-rubber-ducky/detect-ready)). `DELAY 3000` is only a convention. |
| Leonardo / Pro Micro | A cold plug skips the bootloader; the sketch types at once ([Caterina.c](https://github.com/arduino/ArduinoCore-avr/blob/master/bootloaders/caterina/Caterina.c)) |
| Digispark | About 6 s in the bootloader ([config](https://github.com/micronucleus/micronucleus/blob/master/firmware/configuration/t85_default/bootloaderconfig.h)), then re-enumerates `16D0:0753` → `16C0:27DB` |
| pico-ducky | CircuitPython boot + 0.5 s, then runs automatically ([code.py](https://github.com/dbisu/pico-ducky/blob/main/code.py)) |
| Flipper | Only on a manual Run; if pre-armed, connect + 1.5 s ([ducky_script.c](https://github.com/flipperdevices/flipperzero-firmware/blob/dev/applications/main/bad_usb/helpers/ducky_script.c)) |
| Bash Bunny | About 7–10 s |
| P4wnP1 | Waits for the host's keyboard LED report |
| Real case | Enumeration to kbdhid took about 1 s ([CIRCL](https://www.circl.lu/pub/tr-52/)) |

**Is `DBT_DEVICEARRIVAL` for the keyboard guaranteed to come first? No.** win32k opens the keyboard on its *kernel* PnP notification. User-mode notifications arrive later through the PnP service (M, architectural).

**Earlier signals exist** because the stack builds in stages: devnode *enumerated* → started (`USB_DEVICE` interface) → `MI_xx` children → `HID` → `KEYBOARD`. In the prototype's own log, the disk interface trailed `USB_DEVICE` by 36 ms.

**APIs:**
- `RegisterDeviceNotification`: window messages; needs a pumping thread.
- `CM_Register_Notification` ([MS](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_register_notification)): Win8+, threadpool callback, no window. With `CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE` + `FLAG_ALL_DEVICE_INSTANCES` ([MS](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/ns-cfgmgr32-cm_notify_filter)) it delivers `DEVICEINSTANCEENUMERATED` ([MS](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/ne-cfgmgr32-cm_notify_action)). That is the earliest PnP signal; verify it fires on every replug.
- WMI: polled, slowest.
- No published latency comparison exists, so measure.

**Recommended trigger:**
- Arm on the **first** of `DEVICEINSTANCEENUMERATED(USB\*)`, any USB interface arrival, or `GIDC_ARRIVAL`, with a single atomic store before any parsing.
- Non-keyboard devices get a settle window: until 2 s pass with no new devnodes, minimum 3 s, maximum 30 s.
- If a keyboard interface appears, switch to quarantine.
- **Retro-scan:** keep the last 3 s of hook events. If hardware keys landed between enumeration and arming, show them and lock.
- Every re-enumeration re-arms.

## 6. Known attack-platform VID:PIDs

All of these can be changed trivially, except ROM bootloaders (marked *ROM*). A match adds risk; no match proves nothing.

| VID | PID | Device | Conf | Source |
|---|---|---|---|---|
| 03EB | 2401 | Original Ducky (ASF keyboard) | M-H | [usb_atmel.h](https://github.com/avrxml/asf/blob/master/common/services/usb/usb_atmel.h), [CIRCL](https://www.circl.lu/pub/tr-52/) |
| 03EB | 2FF6 / 2FF4 | Ducky DFU / ATmega32U4 DFU *ROM* | H | [usb-ids](https://usb-ids.gowdy.us/read/UD/03eb) |
| 03EB | 2042 | LUFA keyboard demo | H | [LUFA](https://github.com/abcminiuser/lufa/blob/master/Demos/Device/ClassDriver/Keyboard/Descriptors.c) |
| — | — | Ducky Mk2: VID:PID undocumented. Strings "USB Input Device", serial `111111111111` | H | [Hak5](https://documentation.hak5.org/hak5-usb-rubber-ducky/attack-modes-constants-and-variables/attack-modes) |
| F000 | FF01–FF14, FF20, FF21, FFF0 | Bash Bunny attack modes (FF01 = HID) | H | [Hak5](https://documentation.hak5.org/bash-bunny/writing-payloads/attackmode.md) |
| clone | clone | Key Croc copies the host keyboard's IDs. O.MG: set in its WebUI, no default found | H / – | [Hak5](https://documentation.hak5.org/key-croc/writing-payloads/the-attackmode-command.md) |
| 16D0 | 0753 | Digispark bootloader | H | [micronucleus](https://github.com/micronucleus/micronucleus/blob/master/firmware/usbconfig.h) |
| 16C0 | 27DB | DigiKeyboard (V-USB shared keyboard) | H | [usbconfig.h](https://github.com/digistump/DigistumpArduino/blob/master/digistump-avr/libraries/DigisparkKeyboard/usbconfig.h) |
| 16C0 | 05DF, 27D9–27E2 | V-USB shared HID / CDC / MSC IDs | H | [V-USB](https://github.com/obdev/v-usb/blob/master/usbdrv/USB-IDs-for-free.txt) |
| 2341 / 2A03 | 0036 / 8036 | Leonardo bootloader / sketch. 8036 is also the WiFi Duck default | H | [boards.txt](https://github.com/arduino/ArduinoCore-avr/blob/master/boards.txt), [WiFi Duck](https://github.com/spacehuhntech/arduino-avr/blob/wifiduck/boards.txt) |
| 2341 / 2A03 | 0037 / 8037 | Arduino Micro. Malduino and WHID inherit these or the Pro Micro IDs | H / L | same |
| 1B4F | 9205 / 9206, 9203 / 9204 | SparkFun Pro Micro 5 V / 3.3 V | H | [SparkFun](https://github.com/sparkfun/Arduino_Boards/blob/main/sparkfun/avr/boards.txt) |
| 16C0 | 0482 / 0483 / 0487 / 04D0 | Teensy HID / Serial / Ser+HID / keyboard | H | [usb_desc.h](https://github.com/PaulStoffregen/cores/blob/master/teensy4/usb_desc.h) |
| 2E8A | 0003 / 000F | RP2040 / RP2350 BOOTSEL *ROM* | H | [rpi usb-pid](https://github.com/raspberrypi/usb-pid) |
| 2E8A | 0005 / 000A / 000B | MicroPython / pico-sdk / CircuitPython (Pico 2) | H | same |
| 239A | 80F4 / 8120 | CircuitPython Pico / Pico W (**pico-ducky**). Other Adafruit boards are 239A:80xx, 81xx and 00xx | H | [CircuitPython](https://github.com/adafruit/circuitpython/blob/main/ports/raspberrypi/boards/raspberry_pi_pico/mpconfigboard.mk) |
| CAFE | 4000–401F | TinyUSB example defaults | H | [TinyUSB](https://github.com/hathach/tinyusb/blob/master/examples/device/hid_composite/src/usb_descriptors.c) |
| 0483 | 5740 / DF11 | Flipper Zero normal mode (CDC) / STM32 DFU *ROM*. Both are in this machine's baseline | H / M | [furi_hal_usb_cdc.c](https://github.com/flipperdevices/flipperzero-firmware/blob/dev/targets/f7/furi_hal/furi_hal_usb_cdc.c) |
| 046D | C529 | **Flipper BadUSB default** (fake Logitech, no strings); the script's `ID` line overrides it | H | [furi_hal_usb_hid.h](https://github.com/flipperdevices/flipperzero-firmware/blob/dev/targets/furi_hal_include/furi_hal_usb_hid.h) |
| 1D6B | 1347 / 0137 / 0104 | P4wnP1 ALOA (serial `deadbeef1337`) / legacy P4wnP1 / generic Pi gadget | H / H / M | [defaults.go](https://github.com/RoganDawes/P4wnP1_aloa/blob/master/service/defaults.go) |
| 1209 | 2702 | USB Armory (0525:A4A1 / A4A2 for g_ether is L) | H | [wiki](https://github.com/usbarmory/usbarmory/wiki/Host-communication) |
| 303A | 0002 / 1001 | ESP32-S2/S3 Arduino native USB (an ESP32-S2 is in this machine's baseline) / USB-JTAG (built into the chip) | H / M | [USB.cpp](https://github.com/espressif/arduino-esp32/blob/master/cores/esp32/USB.cpp) |
| 1A86 | E129? | CH9329 UART-to-HID, configurable (CH55x ROM bootloader 4348:55E0) | L | WCH datasheet |

## 7. Descriptor scoring

**What can be read without admin:**
- **Device tree.** Walk with `CM_Get_Parent`, `CM_Get_Child` and `CM_Get_Sibling`.
- **`CM_Get_DevNode_PropertyW`:**
  - hardware IDs give VID, PID and `REV_` (bcdDevice);
  - compatible IDs give each interface's class, subclass and protocol (`Class_EF&SubClass_02&Prot_01` = IAD);
  - `BusReportedDeviceDesc` gives the product string;
  - location info gives the port.
- **Missing serial.** If the last segment of the instance ID contains `&`, the device has no iSerialNumber.
- **HID details.** Open the HID interface with access 0. That is allowed even though RIM holds keyboards exclusively ([MS](https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/hid-architecture)). It gives `HidD_GetAttributes`, the string functions, and `HidP_GetCaps`, which shows whether there is an LED output report (usage page 0x08).
- **Speed and bInterval.** Use USBView-style hub IOCTLs; verify they work without admin.

**Weights:**

| Signal | Weight |
|---|---|
| Keyboard plus a network function (RNDIS/ECM) | +40 |
| Keyboard plus mass storage | +35 |
| Keyboard plus CDC serial | +30 |
| VID:PID listed in §6 | +30 |
| Known default strings or serials | +30 |
| Big-vendor VID (046D, 045E, 05AC, 413C) with empty or mismatched strings | +25 |
| Same port re-enumerates with a different VID:PID within 15 s | +25 |
| No LED output report (DigiKeyboard has none) | +20 |
| IAD composite (EF/02/01) containing HID | +15 |
| Keyboard plus mouse from an unknown vendor | +10 |
| No serial, or a static serial such as "0" | +10 |
| V-USB-style bcdDevice 0x0100 or low speed | +5 |
| Speed or poll interval | 0 |
| Identity the user approved earlier | −20 |

A score of 50 or more is high: urge the user to unplug, and lock if any keys arrive. **The score never releases a block.** Every keyboard that isn't allowlisted still gets the challenge.

## 8. Other safety requirements

**Escape hatches:**
- Ctrl+Alt+Del and Win+L always work.
- **Never block the mouse**, so Task Manager stays reachable.
- Cap quarantine at about 3 min, then `LockWorkStation`. Never silently release while the device is still attached; otherwise `DELAY 300000` wins.

**Unlock: a 6-digit code shown on screen, typed anywhere.**
- The hook thread matches digits itself, so no focus is needed.
- Digits arriving < 30 ms apart are ignored.
- More than 40 digits without a match triggers a lock.
- **No mouse-click unlock**: a composite BadUSB can click.
- Injected keys are blocked during quarantine (OSK abuse).

**Honest limits:**
- Any same-user process can kill goodUSB, edit its HKCU Run key and delete its logs. Don't add kill-hardening; it only removes the user's own escape.
- A crash fails open, so run a watchdog that restarts goodUSB and records the gap.

**Storage.** Never open or read the new volume; log only the drive letter and IDs. Advise turning AutoPlay off.

**Logs:**
- Single-instance mutex.
- Session ID and sequence number on every line, with a hash chain.
- Mirror summaries to the Application event log (`ReportEventW`). Interactive users can write to it but not clear it (M, verify).
- **Never persist the user's own keystrokes.** The prototype logged everything the user typed while blocked.

**Autostart.** The HKCU Run key only starts after Explorer. Prefer a per-user logon task with restart-on-failure.

**Rust prior art:**
- [`windows-sys`](https://crates.io/crates/windows-sys).
- [kanata](https://github.com/jtroo/kanata): active. Its LL hook ([llhook.rs](https://docs.rs/crate/kanata/1.11.0/source/src/oskbd/windows/llhook.rs)) skips `LLKHF_INJECTED`; Interception is optional. Best reference.
- [rdev](https://github.com/Narsil/rdev): a "pet project", `grab` is unstable. Avoid.
- [win-hotkeys](https://lib.rs/crates/win-hotkeys) and [willhook](https://docs.rs/crate/willhook/latest): small wrappers.
- [multiinput](https://lib.rs/crates/multiinput): stale since 2020.
- [nusb](https://docs.rs/crate/nusb/0.2.7/source/src/platform/windows_winusb/hotplug.rs): `CM_Register_Notification` filtered to `USB_DEVICE` only. Good pattern, but we need all interfaces plus devnode instances.

**Process layout:**
- `goodusb-core.exe` (no GUI): hook thread; device thread (message-only window, raw input, `SetWinEventHook`, CM callbacks); worker thread (classification, logging, named pipe).
- `goodusb-ui.exe` (egui): restartable.

## Recommendations for goodUSB

1. **Untrusted = anything that arrives after start; the baseline is present devices only.** Today's baseline whitelists the Flipper, ESP32 and DFU devices.
2. **Arm with one atomic store on the earliest signal** (`DEVICEINSTANCEENUMERATED`, any interface, `GIDC_ARRIVAL`). The keyboard interface can trail the first keystroke.
3. **Keyboards: quarantine until the code is entered or the device is unplugged. Other devices: a 3–30 s adaptive settle.** Fixed timers both annoy users and lose to `DELAY`.
4. **At the cap, or when an elevated foreground window is seen, `LockWorkStation`; never silently release.** This closes the UIPI hole and the wait-it-out attack.
5. **Dedicated time-critical hook thread in a core process separate from egui; callback uses only atomics, an SPSC ring and QPC.** Stalls cause key leaks and silent removal, and a process gets one raw-input registration.
6. **Hook liveness via the raw-input cross-check; reinstall on a fresh thread and on every arrival.** Windows gives no removal signal.
7. **Retro-scan keys typed before arming and lock if any are found.** This makes the race visible.
8. **Per-device timing monitor after approval (R1–R3, key-downs only, QPC), monitor mode first.** Catches delayed payloads.
9. **Composite/descriptor score drives messaging and escalation only.** It's informative but forgeable.
10. **Posture check: UAC credential prompt, Administrator protection, standard user, AutoPlay.** No hook can reach the secure desktop.
11. **Logging: mutex, sequence numbers, hash chain, event-log mirror, no user keystrokes on disk.** The prototype dropped lines and doubled as a keylogger.
12. **Latency harness using QPC per signal, with a zero-delay pico-ducky or Leonardo.** The race has to be measured.

## Safety pitfalls checklist

- [ ] Hook not on the UI thread; no I/O, locks, allocation or panics in the callback
- [ ] `KBDLLHOOKSTRUCT.time` (10–16 ms resolution) not used for timing; auto-repeats excluded
- [ ] No idle-time `SendInput` probes (they defeat auto-lock)
- [ ] No trust in "seen before", phantom devices, VID:PID, or serial-less instance IDs
- [ ] No silent release while the device is attached
- [ ] Mouse never blocked; no mouse-only unlock
- [ ] No assumption the hook sees elevated windows, the secure desktop or the lock screen
- [ ] No raw-input registration in the egui process; no promise of per-device blocking
- [ ] No user keystrokes persisted; new volumes never touched
- [ ] Single instance; log buffer cleared only after a successful write; probe tagged via `dwExtraInfo`
- [ ] Docs state plainly that the user can kill goodUSB, edit its Run key or delete its logs, and that a crash fails open
- [ ] No assumption that the keyboard arrival event comes before the first keystroke
