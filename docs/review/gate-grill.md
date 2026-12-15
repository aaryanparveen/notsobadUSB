# Gate grill: the policy-mode quarantine gate (src/gate @ 71de4ba)

Adversarial review, 2026-12-15. Scope: the quarantine gate as implemented in `src/gate`
(policy mode: `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions` + the
PnP sync task + gpupdate), its self-test, approvals, crash safety, UX, and a short note on
"service mode" as a fallback. No code was changed.

Tags: **(V)** verified on this machine, **(C)** read in the code, **(D)** documented by
Microsoft, **(U)** unverified: write a test.

---

## 0. Verdict (read this first)

1. **Policy mode works on this Windows 11 Home machine. Build on it.** The "not enforced"
   verdict was a false negative in the self-test (§1). `setupapi.dev.log` shows the probe
   blocked every time (`Restricted hardware or compatible ID: NOTSOBADUSB\GATE_SELFTEST`,
   `Installation of device is blocked by policy. Error = 0xE0000248`). The test then saw the
   raw-capable software device as `DN_STARTED`. Commit 71de4ba fixes the criterion
   (driver installed = `DEVPKEY_Device_DriverInfPath`) and the coordinator's run at 02:25
   passed, including the layered allow.
2. **Service mode (disable after arrival) must not be the primary mechanism.** It is a
   post-install race and cannot be called a gate (§12). Keep it as a watchdog for one case
   the policy cannot cover: devices Windows has already installed.
3. **The gate as built leaks on this machine today, while showing "on".** The worst hole:
   the device-install policy is never applied to a device Windows has already installed.
   That includes non-present ("phantom") devnodes, and this machine has 153 of them. Two
   are the Flipper Zero's BadUSB keyboard IDs on a known port:
   `USB\VID_046D&PID_C529\5&274D72C6&0&1` and `USB\VID_1234&PID_ABCD\5&274D72C6&0&1` (V).
   Plug the Flipper into that port in BadUSB mode and it types, gate or no gate (§3.1).
4. **The approval path elevates a binary from a user-writable folder** (§5.1). Its success
   report is not verified: the device can stay blocked while the UI says "approved" (§6.1).
   Several crash and restore paths can lose the user's original policy or leave ours behind
   (§9).
5. **Viable on Home, if the corrected design (§14) is built.** What it will still not
   protect against is listed in §13.

### Top holes in priority order

| # | Sev | Hole | Effect |
|---|---|---|---|
| 1 | P0 | Policy never re-checks already-installed devnodes (153 phantoms here, including Flipper BadUSB IDs, the RTL8152 NIC, a USB stick by serial, and an ESP32 with serial "0") | **Leak**: known IDs bypass the gate on replug while the UI says "on" |
| 2 | P0 | The elevated helper runs `current_exe()` from `target\...\release`, where Authenticated Users have Modify. The exe statically imports non-KnownDLLs (cfgmgr32, hid, iphlpapi, dwmapi, uxtheme, bcrypt…). `service::install` copies that exe into Program Files as a SYSTEM service | **Leak**: a medium-IL payload plants a DLL or swaps the exe; the user's UAC "Yes" runs it elevated, then as SYSTEM |
| 3 | P0 | `approve()` sleeps 2.5 s after an async `schtasks /run`. Nodes already in `allowed` are never retried. `CM_Reenumerate_DevNode`'s result is ignored. Nothing checks that a driver was installed | **Misleads**: "approved", but the device is still blocked |
| 4 | P1 | Crash safety: lists are rewritten by delete-then-recreate. `enable()` and `standalone()` delete the old backup first. `restore()` ignores failures and then deletes `Gate` (backups included). `disable` without a backup deletes a foreign policy. The 30 s keep-or-revert is not persisted | **Locks out or misleads**: the user's policy is lost, or ours is left half-written and looks "foreign" |
| 5 | P1 | `DenyRemovableDevices` also catches Bluetooth, Thunderbolt/USB4 PCIe, new monitors and network printers (V, setupapi). Approval only accepts `USB\` roots | **Locks out**: new BT keyboards, docks and printers fail silently. On desktops, a keyboard on a new port, hub or root hub is blocked |
| 6 | P1 | Self-test (HEAD) treats "no driver within 6 s" as a block (absence, not evidence). It does not test compatible-ID matching or the removable layer. It rewrites the real 300-entry allowlist non-atomically. `standalone()` repeats the backup-loss pattern | **Misleads**: possible false PASS, and the layers the gate actually relies on are untested |
| 7 | P1 | Storage-only: read-only is set after the volume mounts read-write (`Persist=0`), so an "always" approval replugs read-write. The volume devnode may itself be blocked by the removable layer (U) | **Misleads**: "read-only" isn't read-only on first mount or on replug. The kernel parses the filesystem regardless |
| 8 | P1 | The snapshot allowlists every present devnode, including present-but-blocked ones and anything plugged in during enable. Re-enabling after a failed attempt promotes blocked devices | **Leak** |
| 9 | P2 | Foreign `AllowDeviceIDs`/`AllowDeviceClasses` are kept but not shown. In layered mode they override our class and removable denies | **Leak** |
| 10 | P2 | One-time approvals: the record includes allow entries that were already there, so revoking removes and uninstalls them. A second approval of the same root overwrites the record. The 3 s poll misses fast re-enumeration. With no service, "once" silently becomes "always" | **Leak / lockout** |
| 11 | P2 | Trust boundary: the card's capabilities come from a fresh descriptor read the device can answer differently. "Full" allows whatever children appear. No fingerprint ties the approval to what the user saw. UAC is not a security boundary | **Leak** (needs a lying device or medium-IL code) |
| 12 | P2 | Status: `Enabled=1` is trusted forever. Nothing checks policy integrity and the self-test never re-runs. "driverless" (any problem) is labelled "Held by the gate". RECOVERY.md points to the old log path | **Misleads** |

---

## 1. Branch: does Windows Home enforce the policy? (resolved: yes)

**Evidence (V):**
- `C:\Windows\INF\setupapi.dev.log`, every probe 01:54, 01:56, 01:58, 02:13 and 02:25:
  `pol: [-] Restricted hardware or compatible ID: NOTSOBADUSB\GATE_SELFTEST`,
  `pol: {Device installation policy check [...] exit(0xe0000248)}`,
  `dvi: Installation of device is blocked by policy. Error = 0xE0000248`.
- The policy check sections show every layer evaluating on Home:
  `Removable devices are restricted` overridden by `[+] Instance ID: …` for present
  devices, and `Installation restriction exists but is not applied to existing device: …`.
- `c_swdevice.inf` (`SWD\GenericRaw`) installs a **null service** (`AddService = ,2`).
  The test devices were created without `SWDeviceCapabilitiesDriverRequired`. Per
  [SW_DEVICE_CREATE_INFO](https://learn.microsoft.com/windows/win32/api/swdevicedef/ns-swdevicedef-sw_device_create_info),
  leaving that bit clear is equivalent to the bus driver setting **RawDeviceOK**. So the
  probe started raw with no driver at all, and the old `DN_STARTED` check counted that as
  "installed" (D).
- The control never appears as a "Device Install" section in the log: successful installs
  take the core fast path and are not logged. **setupapi.dev.log can confirm blocks, not
  successes.**
- The Policy CSP lists DeviceInstallation as Pro/Enterprise/Education only
  ([CSP](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-deviceinstallation)).
  Home enforcement is real but undocumented, so a cumulative update could change it.
  **Re-run the self-test at every boot** (§14.4).

**Decision:** policy mode is the mechanism on Home as well. Drop "service mode" as the
primary mechanism.

---

## 2. Branch: the self-test (HEAD, commit 71de4ba)

What 71de4ba does right (C): driver installed (`DriverInfPath`) is the criterion. A control
must install or the test is void. A probe with a denied ID must get no driver. A third
device, same denied ID with its instance allowlisted, must install: this proves
`AllowDenyLayered` lets approvals work. `--gate selftest` runs with a minimal policy.

**Holes:**

| # | Finding | Why it matters | Fix |
|---|---|---|---|
| S1 | The probe passes on **absence** of a driver within `max(4×control, 6 s)` (`selftest.rs:158`). The control "took 0 ms" here because `SwDeviceCreate`'s callback fires after enumeration, not after install ([docs](https://learn.microsoft.com/windows/win32/api/swdevice/nf-swdevice-swdevicecreate)). If the install queue is busy (Windows Update installing drivers, another device), the probe may simply not have been processed yet → **false PASS** | A false PASS is worse than a false FAIL: the UI would claim enforcement | Require **positive evidence** of a block: a setupapi section for that exact instance ending `FAILURE(0xe0000248)`, and/or `CM_DRP_CONFIGFLAGS` with `CONFIGFLAG_FAILEDINSTALL` (0x40), or problem code 28 (U: which ones a policy block sets). Absence alone = INCONCLUSIVE |
| S2 | Only a **hardware-ID** deny is tested. Every real deny (`USB\Class_03`, `USB\COMPOSITE`…) matches a **compatible** ID | The gate's main layer is unproven | Add a compat probe: hardware ID not denied, `pszzCompatibleIds = NOTSOBADUSB\GATE_COMPAT, SWD\GenericRaw`, deny `NOTSOBADUSB\GATE_COMPAT` → must be blocked |
| S3 | The **removable** layer is untested. It is the only layer that stops vendor-class (`FF`) devices such as RTL8152 NICs, WinUSB and MTP-by-descriptor | Same | Add a removable probe: `CapabilityFlags |= SWDeviceCapabilitiesRemovable` (0x1), IDs not denied → blocked with `Removable devices are restricted`. Plus a removable probe with its instance allowlisted → installs |
| S4 | `set_probe_deny`/`set_allow_probe` call `write_list`, which **deletes and recreates** the whole 300-entry `AllowInstanceIDs` when run on the real policy (`enable()` → `run()`) | A crash mid-test leaves a truncated allowlist (§9) | Append one value (`N+1`) and delete exactly that value afterwards. Never rewrite the list |
| S5 | `standalone()` starts with `reg::delete_tree(TEST_BACKUP)` (`selftest.rs:184`). If a previous standalone run crashed, that key held the **only** copy of the user's original policy. It then backs up our half-modified one | Same backup-loss pattern as `enable()` | If `TestBackup` exists at start, restore from it first |
| S6 | `standalone()` sets `AllowDenyLayered=1` on top of a foreign policy for the duration. That changes the foreign policy's semantics (legacy mode, where Deny always wins, becomes layered) | Brief loosening or tightening of someone else's policy | Refuse `standalone` when a foreign policy exists, or show it first |
| S7 | Run only at enable. Never at boot, never after updates, never after a policy change | "Verified" goes stale silently | Service runs it at every start and after any `RESTRICTIONS` change; the UI shows the timestamp |
| S8 | Leftover `SWD\notsobadUSB\*` phantoms after a crash (Drop never runs) | Clutter only | At start, uninstall leftover `SWD\notsobadUSB\Gate*` phantoms |

About `DriverRequired` (0x8): it would make `DN_STARTED` meaningful, since nothing can
start raw. But the only inbox match is a null-service INF, so with `RawDeviceOK=FALSE` the
**control** could not start either. Keep `SWD\GenericRaw`, keep the `DriverInfPath`
criterion, and add positive block evidence (S1).

---

## 3. Branch: what the policy covers, and where it leaks

### 3.1 P0: devnodes Windows already installed bypass the policy (phantom bypass)

- MS: Prevent policies apply only to installs, unless `*Retroactive` is set
  ([guide](https://learn.microsoft.com/windows/client-management/client-tools/manage-device-installation-with-group-policy)).
  A previously installed devnode that re-arrives is started from its existing driver key.
  No install happens, so no policy check happens. The log's
  `Installation restriction exists but is not applied to existing device` is exactly
  this (V).
- The snapshot allowlist (present devices) is irrelevant here. The **effective** allowlist
  is "every devnode ever installed", present or not.
- **This machine (V)**, `Get-PnpDevice`: 456 devnodes, 153 phantom (USB 54, HID 59,
  STORAGE 12, SWD 15, SCSI 5, USBSTOR 2…). Among them:

| Phantom instance | What it is | Bypass scope |
|---|---|---|
| `USB\VID_046D&PID_C529\5&274D72C6&0&1` | Flipper BadUSB default ID (Logitech receiver), serial-less | Any device presenting 046D:C529 on **port 1 of hub 5&274D72C6** |
| `USB\VID_1234&PID_ABCD\5&274D72C6&0&1` | Flipper BadUSB with a custom ID | Same port |
| `USB\VID_0BDA&PID_8152\00E04C3606D0` | Realtek USB NIC (by serial = MAC) | Any port, any device claiming that serial |
| `USB\VID_346D&PID_5678\FC134DFC01243` | USB mass storage (by serial) | Any port |
| `USB\VID_303A&PID_0002\0` | ESP32-S2/S3 with serial **"0"** | **Any** ESP32 board using that default serial, on any port. A common BadUSB platform |
| `USB\VID_3434&PID_0E21\6&99A2A9D&1&2`, `…&4` | Keychron keyboard, port-based | Any 3434:0E21 clone on those ports |
| `USB\VID_05E3&PID_0610\…` | Hubs | Hubs only (downstream devices are still separate instances) |

- **Fix (pre-driver):** at enable, show the list of phantom devnodes under `USB\`, `HID\`,
  `USBSTOR\`, `SCSI\` (UAS) and `SWD\WPDBUSENUM\`. Default action is **Forget**:
  `CM_Uninstall_DevNode`, children first (DriveCleanup/USBDeview do the same). Re-plugging
  then becomes a fresh install, which the policy checks.
  - Flag the risky ones: keyboards, attack VID:PIDs from `defense-sota.md`, serials like
    `0`.
  - Offer "Trust" per row, recorded as origin `trusted-phantom`.
  - Exclude `BTHENUM` (pairings) and `SWD\MMDEVAPI`.
  - Cost: Windows forgets per-device settings such as COM port numbers and phone names.
- **Fix (backstop):** the service treats a `DEVICEINSTANCEENUMERATED` of an *installed* USB
  devnode that is not in our records as a policy bypass. It disables it, uninstalls the
  subtree and re-enumerates the parent, so the device comes back as new and gated. This has
  the service-mode race (§12) but only for this residual case.
- **Alternative to research:** `DenyDeviceIDsRetroactive=1` with the instance snapshot
  covering every present device. Does layered evaluation spare the allowlisted instances,
  and does retroactive deny stop a phantom's re-start pre-driver? (U) Microsoft warns that
  retroactive deny can brick machines. Do not ship it without a test on a spare machine.

### 3.2 P2: foreign Allow lists override our denies

- `plan()` merges only foreign `AllowInstanceIDs`, `DenyDeviceIDs` and `DenyDeviceClasses`
  (C).
- `write_policy` writes on top of whatever else is in `RESTRICTIONS`, so foreign
  `AllowDeviceIDs`, `AllowDeviceClasses`, `DenyUnspecified`, `AllowAdminInstall` and
  `DenyInstanceIDs` stay active but are never displayed.
- In layered mode an allow beats every deny at a *lower* layer. At the same layer, Prevent
  wins ([CSP](https://learn.microsoft.com/windows/client-management/mdm/policy-csp-deviceinstallation):
  "unless another policy setting at the same or higher layer … prevents"). So:
  - a foreign `AllowDeviceClasses={Net}` beats `DenyRemovableDevices` → a vendor-class USB
    NIC installs;
  - a foreign `AllowDeviceIDs` with a VID:PID beats our class and removable denies for a
    vendor-class device.
- We also switch a legacy foreign policy into layered semantics (`AllowDenyLayered=1`).
- **Fix:** read *all* `Restrictions` values. If any Allow list, `DenyUnspecified` or
  `AllowAdminInstall` is present, show it in the plan and require explicit consent, or
  refuse to enable.

### 3.3 P3: device-ID gaps that only the removable layer covers

- **Interfaces matched by Microsoft OS descriptors:** `USB\MS_COMP_RNDIS` (rndiscmp, class
  Net, PoisonTap-style) and `USB\MS_COMP_MTP` (WPD). On a vendor-class (`FF`) interface
  these are not in `DENY_DEVICE_IDS`, and Net is deliberately not a denied class.
- **Inbox vendor NIC drivers** match by hardware ID (e.g. Realtek `USB\VID_0BDA&PID_8152`).
- In all of these, only `DenyRemovableDevices` stops a non-composite device. It fails when:
  - the root port is wrongly tagged non-removable in ACPI `_UPC`/`_PLD` (common on cheap
    boards);
  - an approved hub's descriptor marks a downstream port non-removable (the `DeviceRemovable`
    bitmap compound devices use).
- **Fix:**
  - Add `USB\MS_COMP_RNDIS` and `USB\MS_COMP_MTP` to `DenyDeviceIDs`.
  - Optionally, at enable, add the `USB\VID_…` hardware IDs of every installed INF of class
    Net, Ports, Modem, Keyboard, Mouse, HIDClass or WPD (from `pnputil /enum-drivers` + INF
    parsing).
  - Warn when a new USB device's top node is **not** removable (`CM_DEVCAP_REMOVABLE`
    clear) on a user-visible port.

### 3.4 P1: removable-layer collateral (lockout and silent failures)

From the 01:54 policy check (V), the removable layer flagged these enumerators:

- `BTHENUM` ×60: every BT pairing;
- `PCI\VEN_8086&DEV_1134/1135`: Thunderbolt/USB4 PCIe;
- `DISPLAY\…`: monitors;
- `SWD\PRINTENUM\…`: printers.

So with the gate on, pairing new Bluetooth headphones or a keyboard, plugging in a TB dock,
plugging in a new external monitor or adding a network printer all silently get no driver.
`validate_root` accepts only `USB\` roots, so there is no approval path either (C).

**Fix:**
- **Class-layer allows for benign classes.** A class allow beats the removable layer and
  loses to our device-ID denies: Monitor `{4d36e96e-e325-11ce-bfc1-08002be10318}`, Printer
  `{4d36e979-e325-11ce-bfc1-08002be10318}`, PrintQueue `{1ed2bbf9-11f0-4084-b21f-ad83a8e6dcdc}`.
- **Generic approvals** for `BTHENUM\`, `BTHLE\`, `BTHLEDevice\` and `PCI\` roots
  (TB/USB4, labelled "direct memory access device; Kernel DMA Protection: on"). Keep BT
  HID blocked by default: BT keyboard injection is a real vector.

### 3.5 Hubs (re-graded)

- `USB\Class_09` is denied, so a new hub gets no driver (C).
- `validate_root` refuses hubs via `cfg::is_hub`, but `is_hub` keys on the installed
  service (`usbhub3`). A blocked hub has no service, so it passes. `func()` returns
  `Other`, so the hub **is** approvable, but only in Full mode and only by accident (C).
- The message "hubs are approved by plugging devices into them" is wrong.
- The real cost: a keyboard with a built-in hub, or a dock, needs N sequential UAC
  approvals. The hub first; then each downstream device appears blocked and needs its own.
- **Fix:**
  - Treat hubs explicitly: show "Hub with N devices behind it" (read the hub's port count
    and connections via `IOCTL_USB_GET_NODE_INFORMATION` after allowing it).
  - Allow the hub, wait for its children to enumerate (blocked), then show **one**
    grouped card for all of them with per-function choices, applied in **one** elevated
    session.
  - Approving a hub never pre-approves future devices on its ports (those are new
    instances).

### 3.6 Raw-capable PDOs

- The self-test shows that raw-capable PDOs start without any driver even when the install
  is denied (V).
- Within the USB tree this only matters below an allowed function driver: a HID collection
  PDO or a USBSTOR disk PDO.
- Raw start of a keyboard collection without `kbdhid` cannot inject keystrokes. Raw start of
  a disk without `disk.sys` creates no volumes.
- Acceptable. Keep the composite/interface denies so these PDOs never exist for blocked
  devices.

### 3.7 P1: the snapshot trusts too much

- `plan()` allowlists every present devnode (`CM_GETIDLIST_FILTER_PRESENT`) (C). That
  includes:
  - devices present but **blocked** (failed install). The log shows four enable attempts;
    any blocked device plugged in during attempt *n* is allowlisted at attempt *n+1*;
  - a BadUSB that happens to be plugged in during enable.
- **Fix:**
  - Snapshot only devnodes with an installed driver (`DriverInfPath` present) plus
    root/system enumerators.
  - List currently plugged external USB devices with their capabilities in the enable
    wizard ("these 7 will be trusted"), each with an untrust option.

---

## 4. Branch: identity

- **Instance ID = VID/PID/serial**, or, without a unique serial, VID/PID plus a hub-port
  path (V: Keychron `3434:0E21\6&18E6232A&0&4`).
  - Serials are device-claimed (`CM_DEVCAP_UNIQUEID`, `report.rs:286`) and clonable.
  - Serial-less IDs are inherited by any device with the same VID/PID on that port.
  - Research already says "instance-ID allowlisting is not identity". The UI must not imply
    otherwise ("Always allow" ≠ "this exact device").
- **Serial collisions** are real: the ESP32 `serial 0` phantom (V). Treat serials like `0`,
  `0123456789ABCDEF` or `000000000001` as non-unique: no "always".
- **Mode-switching devices** (Flipper 0483:5740 serial ↔ 046D:C529 / custom-ID HID ↔ mass
  storage ↔ U2F):
  - each mode is a different VID/PID or interface set, so a new instance is gated (good);
  - **except** when a mode reuses an ID that already has an installed phantom (§3.1);
  - a same-ID mode that adds interfaces (the Flipper USB-UART bridge reportedly adds CDC
    interfaces under the same 0483:5740 serial, U) yields new `MI_xx` children, which are
    gated.
- **Same instance, different function (U).** An approved interface child
  `USB\VID&PID&MI_00\…` keeps its instance ID if a device swaps the class behind `MI_00`
  (storage → HID).
  - If PnP reinstalls on a hardware/compatible-ID change, the instance allow (top layer)
    lets `hidusb` install. A "storage only" approval would become a keyboard.
  - Test with custom firmware.
  - Mitigation: store each approved node's compatible IDs and setup class; the service
    compares them on every arrival (fingerprint below) and disables plus alerts on a
    mismatch.
- **Fingerprint for "always" approvals:** device descriptor (hub-cached via
  `IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX`), config descriptor hash, string
  descriptors, the HID report descriptor once HID is allowed, and child compatible IDs.
  Re-check on arrival in the service. This raises the bar from "spoof VID/PID" to "clone
  every descriptor". It does not stop a full clone.
- **Descriptors of blocked devices stay readable:** `IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION`
  is a hub IOCTL and does not need the device's function driver (the inspector already
  shows them for driverless devices).
  - Caveat: it issues a **fresh** control transfer, so a malicious device can answer the
    inspector differently from the enumeration Windows used (§5.4).
- **Docks:** a USB-C dock enumerates 2 hubs plus NIC, audio, card reader, HID (buttons) and
  billboard. Without grouping that is 6–10 cards and UACs (§3.5 fix).
- **Bluetooth / Thunderbolt:** see §3.4.

---

## 5. Branch: approval path security

### 5.1 P0: the elevated helper and service binary come from a user-writable folder

- `run_elevated` ShellExecutes `std::env::current_exe()` with `runas` (`elevate.rs:50`).
  The app runs from `D:\CTF\goodUSB\target\x86_64-pc-windows-msvc\release\notsobadusb.exe`.
  `icacls` there grants **Authenticated Users: (M)** (V).
- The exe references non-KnownDLLs (V, DLL names in the binary vs the `KnownDLLs` key):
  `cfgmgr32`, `hid`, `iphlpapi`, `dwmapi`, `uxtheme`, `bcrypt`, `dbghelp`,
  `uiautomationcore`, `opengl32`, `libegl`.
  - Static imports and `LoadLibrary` by bare name both search the application directory
    first.
  - Which of these are static imports was not checked (U), but windows-sys `link!`
    imports such as cfgmgr32 and hid are static.
  - Static imports resolve before `main`, so `SetDefaultDllDirectories` cannot help.
- **Attack:** a medium-IL payload drops `hid.dll` (or swaps the exe) and waits. The user
  clicks Allow, then UAC Yes ("notsobadUSB", unknown publisher, but expected), and the
  payload runs elevated.
- `service::install` then copies `current_exe()` (by path, `service.rs:92`) into Program
  Files and registers it as **LocalSystem**. A swapped file on disk becomes the service.
- **Fix:**
  - Elevate **only** `C:\Program Files\notsobadUSB\notsobadusb.exe` (known-folder path,
    reparse check as `ensure_install_dir` already does).
  - First-time install comes from an installer, or from a copy whose hash is checked
    against the running image read through a handle opened at process start without
    `FILE_SHARE_WRITE|DELETE`.
  - Better: make the elevated/CLI side a **tiny separate binary** without egui, OpenGL or
    UI Automation imports.
  - Code-sign it so UAC shows a verified publisher.

### 5.2 Medium IL forging the request

- Any medium-IL process can launch `--gate approve <id> full always`. The defence is the
  helper's own confirmation built from its own re-read (C, `elevate.rs`): keep it. The
  strings are sanitized (`win::sanitize` strips controls and bidi, V in tests).
- Weaknesses:
  - The confirmation `MessageBox` defaults to **Yes** (`MB_YESNO`, no `MB_DEFBUTTON2`). A
    held Enter key or the auto-repeat of an already-allowed keyboard confirms it.
  - It is on the normal desktop: medium IL cannot click it (UIPI) but **can overlay** it
    with fake text.
  - **UAC is not a security boundary**
    ([MSRC servicing criteria](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria)).
    At the default UAC level an admin user's medium-IL code can auto-elevate through known
    bypasses and then run the helper's code path directly. "A medium-IL payload cannot
    approve itself" therefore holds only with UAC at "Always notify" or for a standard
    user. State that in the UI and docs.
- **Fix:**
  - `MB_DEFBUTTON2` for Full/Always on devices with TYPE/NET functions.
  - v2: the service shows the decision on a **private desktop** in the user's session
    (`CreateDesktop` with a SYSTEM-plus-user DACL, `SwitchDesktop`), as KeePass's secure
    desktop does. No UAC; medium IL can neither draw on nor inject into it. Hardware input
    still works, but only already-allowed HID exists.

### 5.3 TOCTOU: swap after confirmation

- The helper inspects, the user confirms, then `approve()` re-locates by instance ID and
  runs 8 rounds of up to ~4 s each, allowing whatever blocked children appear (C).
- A serial-less device swapped on the same port, or a serial clone, inherits the allow.
  New children appearing during the rounds are allowed by mode filter, not by "what the
  user saw".
- **Fix:**
  - The card passes the fingerprint it displayed. The helper recomputes it; on mismatch it
    refuses.
  - The helper records the expected interface classes and allows only children whose
    compatible IDs map to them.
  - Re-check the fingerprint after the parent starts. If the device "changed its story",
    revoke, uninstall and alert.

### 5.4 The device can lie to the inspector

- The UI chooses buttons from `GET_DESCRIPTOR_FROM_NODE_CONNECTION` results (C,
  `inspector.rs`), and the hub driver fetches those fresh. `usbccgp` reads the config
  descriptor again when it starts.
- A device can show "mass storage" to the card and enumerate "keyboard" to `usbccgp`.
  - "Storage only" stays safe: children are filtered by their **actual** IDs.
  - "Allow once" and "Always" enable whatever is really there.
- **Fix:** §5.3, plus base the card on PnP IDs where possible (non-composite devices:
  device-level compat IDs come from the enumeration Windows used). Label anything from a
  fresh read as "the device says".

### 5.5 A BadUSB mouse or keyboard clicking UAC

- The secure desktop accepts hardware input, so any **allowed** HID (or a cloned or phantom
  one, §3.1) can press Alt+Y on UAC or click it. The user-mode keyboard shield never sees
  the secure desktop or input to elevated windows (UIPI; research §4).
- A blocked device has no HID stack, so it cannot.
- This is another reason §3.1 is P0.

---

## 6. Branch: approval correctness

| # | Finding (C) | Effect | Fix |
|---|---|---|---|
| A1 | `sync(false)` starts the PnP policy task with `schtasks /run`, which returns immediately, then sleeps a fixed 2.5 s (`policy.rs:49-52`) | If propagation takes longer, `CM_Reenumerate(RETRY_INSTALLATION)` is denied again | Wait for the task to finish (query its last run time / last result, or poll the effect) with a bounded timeout |
| A2 | The round filter skips nodes already in `allowed` (`policy.rs:~258`), so a node denied in round 0 by A1 is never retried; the loop ends with `todo` empty → `Ok` | **UI says "approved", device still blocked** | Track per-node state; retry every allowed node until it has `DriverInfPath` + `DN_STARTED` and no problem, or a timeout |
| A3 | `CM_Reenumerate_DevNode`'s return code is ignored. MS: callers need **SeLoadDriverPrivilege** ([docs](https://learn.microsoft.com/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_reenumerate_devnode)), which is present but disabled in an admin token | Silent no-op if denied (U) | Enable the privilege (`AdjustTokenPrivileges`), check the `CR_*` code, report it |
| A4 | No final verification; returns the list of IDs "allowed" | Misleads | Return per-function results: "storage: working (read-only); keyboard: still blocked (by choice)" |
| A5 | `Once` stores `allowed`, which includes IDs that were **already** on the allowlist (`add_allows` skips them but they are still pushed, `policy.rs:270`). `revoke_once` removes them **and uninstalls** those nodes | Removes snapshot or foreign allows; uninstalls nodes the user trusted | Record only IDs this approval actually added; tag every allow entry with its origin in our own key |
| A6 | `set_multi(instance, &allowed)` overwrites the record when the same root is approved twice (`policy.rs:282`) | The first approval's nodes are never revoked: once becomes always | Merge records |
| A7 | One-time revocation polls every 3 s for "root absent" (`service.rs:217`) | A device that re-enumerates within 3 s (USB reset, Flipper mode switch back) keeps its "once" approval | Revoke on `CM_NOTIFY_ACTION_DEVICEINSTANCEREMOVED` (event-driven); reconcile at service start |
| A8 | If `service::install` fails, enable continues ("one-time approvals will not auto-revoke") and the UI still offers "Allow once" | Once silently becomes always | Disable "once" with a reason when the service isn't running; show a degraded state |
| A9 | Up to 8 × (2.5 + 1.5) s ≈ 32 s with a hidden console | The user thinks it hung | Progress over the result channel; typical target < 5 s |
| A10 | `driverless` = any problem code (`report.rs:240`), so a Code 43/10 device shows "Held by the quarantine gate" | Misleads; approving does nothing | Only call it "blocked by the gate" when `DriverInfPath` is absent and the install failed by policy (setupapi `0xE0000248` for that instance, U: ProblemStatus) |

---

## 7. Branch: "Allow as storage only"

- **Order of events:**
  - `approve()` allows the parent, the storage interface and USBSTOR/disk.
  - The disk starts. The volume is mounted on first open, which happens almost
    immediately (Explorer, Defender, the shell hardware service, AutoPlay).
  - Only after the rounds finish plus 1.5 s does `make_disks_read_only` set
    `DISK_ATTRIBUTE_READ_ONLY` and dismount (C).
- **Consequences:**
  - The filesystem is first mounted **read-write**. A dirty NTFS log is replayed (host
    writes), and the host may write `System Volume Information`.
  - The kernel parses the hostile filesystem whether or not it is read-only. That is the
    bigger risk: research §1 lists FAT, NTFS and exFAT CVEs exploited via removable media
    or VHD.
  - Read-only protects the stick's contents, not the PC.
- **"Always" + storage:** `Persist=0` (`policy.rs:336`), so the next plug mounts read-write.
  On replug nothing re-applies read-only: approvals are not stored with their mode. The
  HID/NIC children stay blocked (never allowed). Only read-only is lost.
- **`SET_DISK_ATTRIBUTES.Persist`** = "persisted across reboots"
  ([docs](https://learn.microsoft.com/windows/win32/api/winioctl/ns-winioctl-set_disk_attributes)).
  Whether that holds across replug of a removable disk is undocumented (U). If used, it
  **must be cleared on revoke and uninstall**, or the user's stick stays read-only on this
  PC forever.
- **Volume devnode (U).** `STORAGE\Volume\…` is a new instance per volume, sits outside
  the USB subtree (its parent is volmgr), and `approve()` never allows it. If Windows
  reports it removable, the removable layer blocks its install. Test whether an approved
  stick gets a drive letter.
- **WPD for a stick:** `SWD\WPDBUSENUM\…` is a new instance and its class (WPD) is denied,
  so the "Portable Devices" view fails. Harmless; Explorer uses the drive letter.
- **MTP phones:** the MTP function node (the root of a non-composite phone, or the
  `MI_xx` child matched by `USB\MS_COMP_MTP` under a composite phone such as the Samsung
  phantom here) is class WPD.
  - `func()` maps it to `Func::Other`: only the `SWD\WPDBUSENUM` prefix counts as
    storage, and that node lives outside the USB subtree.
  - So storage-only allows nothing useful for a phone (at most the composite parent).
  - The card needs a "Phone (files)" mode or should offer Full only.
- **Fix:**
  - Present storage-only as "keyboard and network parts stay blocked; files open
    read-only after a few seconds; Windows still reads the filesystem."
  - Make "always" + storage store the mode; the service re-applies read-only on disk
    arrival (from `GUID_DEVINTERFACE_DISK`) and dismounts. Optionally try `Persist=1` with
    cleanup.
  - Default for unknown sticks: **Inspect only** (descriptors, no mount). The sandbox
    reader is in research §3.

---

## 8. Branch: lockout and recovery

| Scenario | Today | Fix |
|---|---|---|
| Laptop | Internal keyboard and touchpad (i8042, I2C-HID, internal USB) are present → allowlisted | — |
| Desktop, only a USB keyboard, moved to another port or hub | New instance (serial-less) → blocked → no typing. The mouse can still reach the app if it is allowed | Enable wizard detects "no non-removable keyboard" and forces a **port-learning** step (plug keyboard and mouse into each port you use; snapshot those). Offer **keyboard-friendly mode** (below) |
| BIOS/chipset update changes PCI instance IDs → root hub IDs → **every** port-based child ID | All serial-less devices are new → blocked at next boot | Service at boot detects "N allowlisted USB instances gone, N blocked arrivals with the same VID:PID and port numbers". Show a mass-reapprove card; still needs a mouse → keyboard-friendly mode |
| New BT keyboard or mouse | Blocked, no approval path (§3.4) | Generic approvals |
| Gate shows "on" but the policy was half-written or left by a crash | No detection (§9) | State machine + integrity check |
| Recovery | RECOVERY.md: same port / laptop keyboard / admin shell / WinRE (`reg load` the offline SOFTWARE hive). It points to `%ProgramData%\notsobadUSB\gate.log`, but the log moved to Program Files (C) | Fix the path. Note the BitLocker/Device Encryption recovery key. Check whether a kernel-side copy in `HKLM\DRIVERS\DriverDatabase\Policies` exists while the gate is on (U: research says `pnppolicy.dll` references it; it was absent with the gate off, V) and add it to the WinRE steps if so |

**Keyboard-friendly mode** (opt-in, for desktops). Remove `USB\COMPOSITE`, `USB\Class_03`,
`HID_DEVICE_SYSTEM_KEYBOARD/MOUSE` and the HID, Keyboard and Mouse classes from the
denies. Keep `Class_01/02/06/07/08/0A/0B/0E/E0/EF`, `MS_COMP_*` and removable.

- Composite keyboards and mice install. Storage, network and serial children of a composite
  stay blocked by their interface-class denies.
- New keyboards are then the **shield's** job: hold until the 6-digit code is typed on that
  keyboard (attributed via raw input `hDevice`).
- Weaker against keystroke injection (UIPI and secure-desktop gaps) but lockout-proof. Label
  it as weaker.

**Never** auto-allow "the first keyboard when none is present" (research §6.3).

---

## 9. Branch: state and crash safety (open findings from the earlier review)

| # | Finding (C) | Failure | Fix |
|---|---|---|---|
| K1 | **Non-atomic list writes.** `reg::write_list` = `delete_tree` + create + N `RegSetValueEx` (`reg.rs:163`). Used for the 300-entry allowlist on enable, **every** approval (`add_allows` rewrites the whole list), revoke and the self-test | A crash or power loss mid-write leaves the allowlist empty or truncated. Never retroactive, so current devices keep running, but any reinstall (Windows Update driver update, phantom purge, port change) of a trusted device is denied. A policy refresh in the window sees a partial list | Append = set value `N+1`. Remove = shift values down in place (each `RegSetValueEx` is atomic; an entry is momentarily duplicated, never missing), then delete the tail. Bulk enable: write all values before setting the list's enable flag. Or one KTM transaction (`RegCreateKeyTransactedW`; deprecated but works) |
| K2 | **Backup loss on interrupted enable.** `enable()` starts with `reg::delete_tree(BACKUP_KEY)` (`policy.rs:98`) | Scenario: enable crashes after `write_policy` but before `Enabled=1`. `state()` then reports `enabled=false, foreign_policy=true`. The next enable deletes the real backup, backs up **our** half-policy as "pre-existing", and every later disable restores our policy: the gate can never be turned off from the app | A persistent `State` (`Enabling`/`On`/`Disabling`) written and flushed **before** touching `RESTRICTIONS`. Never delete a backup unless `State=Off` after a verified restore. On every start (helper, service), finish an interrupted transition |
| K3 | **Restore error handling.** `restore()` ignores `delete_tree(RESTRICTIONS)`'s bool, copies the backup into whatever is left (a merge if the delete partly failed), then **deletes `GATE_KEY` including `Backup`**, ignores the sync result and returns `Ok` | A partial delete leaves a mix of our denies and their policy with no backup left. The UI says "off · previous policy restored" while the kernel still enforces until the next refresh (the apparent lockout) | Restore = verify the delete; copy; **read back and compare** to the backup hash; sync and verify; only then delete the backup. Return `Err` on any mismatch and keep the backup |
| K4 | **`disable` without a backup deletes a foreign policy.** `disable()` → `restore()` → unconditional `delete_tree(RESTRICTIONS)` | `--gate disable` (or a stale UI toggle) on a machine with someone else's policy and the gate never enabled wipes their policy | Disable acts only on `State≠Off`, and only on values we recorded writing |
| K5 | **Keep-or-revert is in-process only.** The 30 s dialog runs in the elevated helper; if the helper dies, the session ends or the machine loses power, the gate stays on. It also tests nothing (non-retroactive: current devices always still work). `FindWindowW(class, caption)` can hit a same-titled medium-IL window | False comfort | Drop it. Replace it with the desktop lockout checks in §8. If kept, persist `Probation{deadline}` and let the service revert at boot |
| K6 | `enable` when already enabled returns `Ok("already enabled")`, then `cli` reinstalls the service and shows keep-or-revert; "No" or a timeout **disables** the gate | Accidental disable | Return early in `cli` |
| K7 | `foreign_policy = !enabled && exists(RESTRICTIONS)` | Our own crashed half-write reads as "foreign" (K2) | Recognise our writes by a hash of the expected content stored in our key |
| K8 | `TestBackup` lives under `GATE_KEY`, which `restore()` deletes wholesale | Cross-contamination with S5 | Separate keys; recovery order defined by `State` |
| K9 | The ACL of `HKLM\SOFTWARE\notsobadUSB\Gate` is inherited (Admins/SYSTEM write, Users read) | OK as long as it stays admin-only | Keep; set it explicitly at creation |

---

## 10. Branch: the service in policy mode

- **Today:** LocalSystem, binary in Program Files, revokes "once" approvals by polling
  (C). Restart-on-failure is set.
- **Service down = fail-closed for new devices:** the policy stays in the registry and
  kernel. Fail-open only for "once" approvals, which are not revoked until it returns.
  Show this as a degraded state.
- **An admin can stop or delete it.** The gate does not defend against admin/SYSTEM. Say so.
- **Responsibilities in the corrected design:**
  1. Recover the state machine.
  2. Event-driven once-revocation.
  3. Phantom/bypass watchdog (§3.1).
  4. Fingerprint check on arrival of "always" devices.
  5. Re-apply read-only for storage-only "always" approvals.
  6. Policy integrity watch (`RegNotifyChangeKeyValue` on `RESTRICTIONS`).
  7. Self-test at boot.
  8. Read-only status pipe for the app (research §4 pipe design).
  9. v2: secure-desktop decision prompts.

---

## 11. Branch: UX and status honesty

What the user saw: a greyed toggle with no reason (the self-test failure text was only in
`gate.log`), and approvals buried in the device page decide bar.

**States the UI must distinguish:**

| State | Shown as | Condition |
|---|---|---|
| Off | "Quarantine gate: off" + [Turn on] | `State=Off` |
| On, verified | "New USB devices wait for your approval · verified 02:25" | Policy intact (hash), self-test v2 passed at this boot, service running |
| On, degraded | Amber, plus each reason as a line: "service stopped: one-time approvals won't expire"; "12 previously used devices are trusted without checks [Review]"; "self-test not run since boot" | — |
| Not enforced | Red: "Windows is not enforcing the gate: <what changed / which probe failed>" [Repair] [Log] | Integrity mismatch or self-test fail |
| Unavailable | Plain text with the reason and what was tried; never a bare greyed toggle | Enable failed |
| Busy | Progress with steps (snapshot, policy, sync, self-test) | — |

**Never** say "protected". Say what is enforced and since when.

**Blocked-device card** (toast and tray balloon, plus a persistent row on the Protection
page):

- **Header:** "New USB device blocked". Sanitized claimed name, vendor from the VID
  database ("claims to be"), port label ("left USB-C").
- **Capability chips:** TYPE · POINT · NETWORK · STORAGE · SERIAL · CAMERA · AUDIO ·
  VENDOR, each tagged "from Windows" (PnP IDs) or "device says" (fresh descriptors).
- **Buttons:** [Allow storage only] (primary when storage is present together with
  TYPE/NET) · [Allow once] (only if the service is running) · [Always allow] (only with a
  unique, non-placeholder serial; red when TYPE/NET is present) · [Keep blocked] (no UAC;
  mutes this instance). "More…" holds Keyboard/mouse only.
- **Flow:** click → UAC (Program Files binary, signed) → **one** compact elevated
  confirmation built from the helper's re-read. It is pre-filled with the chosen mode,
  Enter = confirm for storage-only, and the default button is "Cancel" for Full/Always with
  TYPE/NET. Then the result appears on the card. That is one click, UAC, then Enter. v2
  with the service's secure-desktop prompt: one click, no UAC.
- **Failure states on the card:**
  - UAC declined → "Not allowed (admin prompt declined)". The card stays.
  - Helper error → the exact message plus [Log].
  - Device unplugged → "unplugged" (collapse).
  - Partly applied → per-function lines.
  - Fingerprint mismatch → "This device changed what it claims to be. Kept blocked."
  - Still installing after the timeout → [Retry] (no new UAC within the same helper
    session).
- **Rate limit:** at most one card per port per 10 s. A device that keeps re-enumerating
  with new serials gets one "port is flooding new devices" card [Ignore this port until
  replug].

**Protection page:**

- Blocked now and recent.
- Approved: device, mode, origin (snapshot / trusted-phantom / once / always), last seen,
  fingerprint status, [Revoke] (UAC; warns "this disconnects it now").
- Trusted at enable: collapsed count.
- Phantoms forgotten: count.
- Policy summary: our values plus any foreign ones.
- Self-test history.

---

## 12. Branch: service mode (fallback only)

Use it only if self-test v2 says the policy is not enforced. No evidence of that on Home.

| Question | Answer |
|---|---|
| Race | Research: a HID device can type about 25 ms after its stack starts. The window between `DEVICEINSTANCEENUMERATED` and `CM_Disable_DevNode` taking effect contains the full install plus start. On re-plug of a device whose driver is now installed, stacks start before a user-mode callback reacts. NIC: DHCP and routes within seconds (PoisonTap's `/1` routes). Storage: volume mount and AutoPlay/thumbnail parsing on first open |
| Shield coverage | User-mode LL hook only: misses input to elevated windows (UIPI) and the secure desktop (research §4) |
| Disable semantics | `CM_DISABLE_PERSIST` (Win10+) "disables the device across reboots" ([docs](https://learn.microsoft.com/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_disable_devnode)). Without it, a replug gets a fresh devnode state and starts immediately. With it, uninstall must re-enable every devnode we disabled (keep a record) or devices stay dead after removal. Query-remove can be vetoed by open handles (`CR_REMOVE_VETOED`, e.g. a volume in use) (U: veto behaviour of HID/NDIS stacks) |
| Identity | The attacker picks a new serial or VID:PID per attempt, so every attack is a first-time race |
| Verdict | Call it "detect and cut off", never "gate". In policy mode its only legitimate use is the phantom/bypass watchdog (§3.1) |

---

## 13. What the corrected gate still does NOT protect against

1. **Clones** of an approved instance: VID/PID/serial, or VID/PID plus port without a
   serial, with matching descriptors. The fingerprint narrows this to full clones.
2. **Enumeration-time kernel bugs** in xHCI and usbhub3 (descriptor parsing happens before
   any policy). Patching is the only answer.
3. **Anything the user approves.** An approved keyboard types immediately, so keep the
   shield's typing rules active for approved keyboards. An approved stick's filesystem is
   parsed by the kernel; read-only does not change that.
4. **Admin/SYSTEM attackers.** They can delete the policy or stop the service. At the
   default UAC level an admin user's medium-IL code can auto-elevate (UAC is not a boundary).
5. **Physical/electrical attacks** (USB Killer) and DMA before driver load. Thunderbolt DMA
   is Kernel DMA Protection's job (on here, research §0).
6. **Devices on a port Windows reports non-removable**, with an inbox vendor-ID driver
   (§3.3), unless the extra hardware-ID denies are added.
7. **Previously installed devices the user chose to trust** (phantom "Trust").
8. **Keyboard-friendly mode** (if chosen): keystroke injection falls back to the shield's
   limits.

---

## 14. Corrected design

### 14.1 Mechanism

Policy mode on every edition where self-test v2 passes. Service as watchdog. No service
mode unless self-test v2 fails.

**Policy content** (`…\DeviceInstall\Restrictions`):

- `AllowDenyLayered=1`.
- `AllowInstanceIDs`:
  - devnodes **with an installed driver** at enable, plus root/system enumerators;
  - phantoms the user chose to trust;
  - approvals.
  - Every entry is mirrored with its origin, mode and fingerprint in
    `HKLM\SOFTWARE\notsobadUSB\Gate\Approvals`. The policy list is derived from those
    records and written only by append or in-place shift.
- `DenyDeviceIDs`: the current list + `USB\MS_COMP_RNDIS` + `USB\MS_COMP_MTP`
  (+ optionally the `USB\VID_` IDs of installed Net, Ports, Modem and HID-type INFs). Still
  no `USB\Class_FF`.
- `DenyDeviceClasses`: as now (HIDClass, Keyboard, Mouse, Ports, WPD).
- `AllowDeviceClasses`: Monitor, Printer, PrintQueue (collateral fix; loses to the
  device-ID denies).
- `DenyRemovableDevices=1`.
- Never `*Retroactive`, never `DenyUnspecified`.
- Foreign values: shown. Enabling over any foreign Allow list, `DenyUnspecified` or
  `AllowAdminInstall` requires explicit consent.

**Phantoms:** forget them at enable by default (§3.1), with per-row Trust.

**Sync:** run the PnP task and **wait for completion**. `gpupdate` only if verification
fails. Then verify (self-test v2 on the real policy).

### 14.2 State machine

Persisted in `HKLM\SOFTWARE\notsobadUSB\Gate`, flushed with `RegFlushKey`:

```
Off --enable--> Enabling{backup_written, policy_written, phantoms_done, synced}
    --self-test v2 pass--> On{verified_at, policy_hash}
    --any failure--> Disabling --verified restore--> Off{last_error}
On --integrity mismatch / self-test fail--> NotEnforced (alert; Repair re-writes the policy, never auto-disables)
On --disable--> Disabling --verified restore--> Off
start of helper/service: Enabling|Disabling => finish the transition first
```

- The backup is written once, with a hash. It is deleted only in `Off` after a verified
  restore.
- Disable order: deny flags off first, then allow flags, then lists, then restore the
  backup. At no point is a deny active without the allowlist.

### 14.3 Approval flow

1. The app sees `DEVICEINSTANCEENUMERATED` (USB under a hub) and shows "checking…". The
   shield holds keys as today.
2. The install fails by policy: `DriverInfPath` absent plus problem 28, or the setupapi
   section for that instance with `0xE0000248`. The card appears (§11). If the device
   instead **got** a driver and is not in our records, that is a bypass: the service acts
   (§3.1) and the card says so.
3. Click → ShellExecute `runas` of the **Program Files** helper:
   `--gate approve <instance> <mode> <once|always> <fingerprint>`.
4. Helper:
   - `SetDefaultDllDirectories(SYSTEM32)`;
   - `validate_root` (USB, BT and PCI roots; hubs explicit);
   - re-read, recompute and compare the fingerprint;
   - one confirmation (default Cancel on risky Full/Always);
   - enable SeLoadDriverPrivilege.
5. Apply:
   - append the allows for the root and the expected children (by interface class seen);
   - wait for the sync;
   - `CM_Reenumerate(RETRY_INSTALLATION)` with the result checked;
   - poll each node to installed + started, retrying, bounded at about 20 s;
   - new children not in the expected set stay blocked and are reported;
   - storage-only: read-only on disk arrival plus dismount; record the mode.
6. Result: per-function status via the exit code plus a result record the app can read.
7. Once: the service revokes on `DEVICEINSTANCEREMOVED`. Revocation removes only allows this
   approval added and uninstalls its nodes. "Once" is unavailable without the service.
8. Revoke (Protection page): UAC → remove the origin-tagged allows → uninstall the subtree
   → sync.

### 14.4 Self-test v2

Uses SwDevice probes (needs admin: helper or service), on the **real** policy and at every
boot:

| Probe | Setup | Pass condition |
|---|---|---|
| control | ID not denied | Driver installed within 20 s, else INCONCLUSIVE (with a reason) |
| hwid | Hardware ID denied | **Positive** block evidence (setupapi `0xE0000248` for that instance, or `FAILEDINSTALL`/problem 28), plus no driver after the control's time ×4 (min 6 s) |
| compat | Only a compatible ID denied | Blocked (positive evidence) |
| removable | `SWDeviceCapabilitiesRemovable`, IDs not denied | Blocked ("Removable devices are restricted") |
| layered | Denied hwid, instance allowlisted | Installed |
| layered-removable | Removable, instance allowlisted | Installed |

- List edits for probes: append and delete single values only.
- Cleanup: close, uninstall, and sweep stale probe phantoms at the next start.
- Store the result with time and OS build; the UI shows it.

### 14.5 Failure handling

| Failure | Behaviour |
|---|---|
| Self-test fails at enable | Restore, `Off{reason}`, and the Protection page explains which probe failed, with the setupapi excerpt |
| Self-test fails at boot with the gate on | `NotEnforced` alert. Keep the policy (never fail open by auto-disabling) |
| Integrity mismatch | Alert with a diff of expected vs actual. [Repair] (UAC) re-writes |
| Service missing or stopped | Degraded. "Once" disabled; integrity and fingerprint checks not running |
| UAC declined, device vanished, fingerprint mismatch, partial install | Card states (§11) |

### 14.6 Uninstall

1. `--gate disable` → `Disabling`.
2. Restore the exact backup, or remove only the values we recorded writing.
3. Verify by read-back hash; sync and verify.
4. Clear any persisted disk read-only attributes we set (records).
5. Remove the service and its binary.
6. Delete `Gate` last → `Off`.

Approved devices stay installed (harmless). Devices blocked while the gate was on retry
install when replugged. Optionally offer "install blocked devices now" (`CM_Reenumerate`
with retry), since the user asked to loosen.

---

## 15. Harmless acceptance tests

**Setup:**
- Gate on with self-test v2 PASS.
- Note the end offset of `setupapi.dev.log`.
- Run `pnputil /enum-devices /problem` before and after each test.
- Notepad focused for HID tests.
- Flipper scripts only type a marker, e.g.
  `ID 1234:5678 notsobadUSB:GateTest` / `DELAY 1000` / `STRING gate-test-should-not-appear`.
  Use a fresh random ID per run when testing "new device".

| # | Test | Expected (current code) | Expected (corrected) |
|---|---|---|---|
| T1 | Flipper in normal serial mode (0483:5740, serial `FLIP_AIRPODS`, present at snapshot) on any port | Works (serial-based instance allowlisted) | Same (positive control) |
| T2 | Flipper BadUSB with a **new random ID** on any port | Blocked; marker not typed; setupapi shows a policy block for `USB\VID_1234&PID_5678` | Same + card with TYPE |
| T3 | Flipper BadUSB with default **046D:C529** on **port 1 of hub 5&274D72C6** | **Types the marker** (phantom bypass, §3.1) | Blocked (phantom forgotten at enable) or bypass alert + cut-off (watchdog) |
| T4 | Same with ID **1234:ABCD** on that port | **Types** | Blocked |
| T5 | Approve T2 as keyboard-only once → type → unplug → replug within 1 s and after 5 s | Works; revocation may miss the 1 s replug (A7) | Revoked on removal both times; replug blocked |
| T6 | Approve T2 with the sync task delayed (approve right after a reboot or while Windows Update installs) | May say "approved" while still blocked (A1/A2) | Waits; reports truthfully |
| T7 | Flipper Mass Storage app (disk image; app-catalog app, if installed) on a new port → [Allow storage only] → `echo x > X:\t.txt` | Drive appears (U, volume devnode); first mount read-write; read-only after a few seconds | Read-only stated honestly; HID/NIC blocked; check for a drive letter |
| T8 | T7 with "always", replug | Mounts **read-write** (Persist=0) | Read-only re-applied by the service |
| T9 | Flipper USB-UART bridge (same 0483:5740 serial, extra CDC interfaces) | New `MI_xx` children blocked by `Class_02`/`0A` | Same + card "known device exposes new functions" |
| T10 | Flipper U2F | Blocked (`Class_03`); keyboard-only approval enables FIDO | Same |
| T11 | Plain USB stick `346D:5678` (phantom by serial) on any port | **Mounts** (phantom bypass) | Blocked → storage-only approval |
| T12 | A brand-new USB stick | Blocked; storage-only approval works (check the volume devnode) | Same |
| T13 | RTL8152 USB Ethernet (`00E04C3606D0`, phantom) | **NIC comes up** (bypass) | Blocked; "Allow once" → DHCP works; unplug → revoked; replug blocked. Run `route print` before/after: no unexpected `/1` routes |
| T14 | A new USB hub with a stick behind it | Hub blocked; Full approval works by accident; the stick then needs its own approval | Grouped card, one elevated session |
| T15 | Pair a new Bluetooth device / plug in a new monitor | Silently no driver (removable layer) | Monitor installs (class allow); BT gets an approval card |
| T16 | Kill the elevated helper right after "snapshot" during enable, then enable again | Backup lost / our half policy treated as foreign (K2) | `Enabling` recovered: restored, then a clean enable |
| T17 | As admin, delete `DenyDeviceIDs` (flag) while on | UI still says "on" | `NotEnforced` alert within seconds |
| T18 | Disable → `reg export` of `Restrictions` before enable vs after disable | May differ on error paths (K3/K4) | Byte-identical; service gone; no read-only left on disks |
| T19 | Plant a harmless `hid.dll` that only writes a file next to the dev build, then approve (dev only, on a test VM) | Loaded elevated (§5.1) | Not loaded (helper runs from Program Files) |

---

## 16. Reuse vs replace

| Piece | Verdict |
|---|---|
| `mod.rs`: constants, `Mode`, `safe_instance_id`, `program_files()`/`system32()` from known folders, deny lists | Reuse; extend the deny lists (§14.1) |
| `reg.rs`: open/create/value helpers, `values()` with buffer growth | Reuse. **Replace `write_list`** (in-place append/shift). Make `delete_tree`/`copy_tree` failures fatal where they matter |
| `selftest.rs`: SwDevice plumbing, `DriverInfPath` criterion, layered probe | Reuse; add positive evidence, compat and removable probes, single-value list edits, crash-safe standalone (§2) |
| `policy.rs`: `func`/`permitted`/`subtree`/`validate_root` | Reuse with fixes: explicit hubs; BT/PCI roots; expected-set filtering; MTP mode |
| `policy.rs`: `enable`/`restore`/`disable`/`add_allows`/`remove_allows`/`approve`/`revoke_once`/`make_disks_read_only` timing | **Replace** with the state machine, origin-tagged records, verified apply and event-driven revocation (§9, §6). Keep the IOCTL code for read-only |
| `elevate.rs`: `log_line` (Program Files, reparse-safe), CLI dispatch, sanitized confirmation text | Reuse. **Change `run_elevated`** to the Program Files binary. Add `MB_DEFBUTTON2`. Drop keep-or-revert and the `FindWindow` trick |
| `service.rs`: SCM install/status/failure actions, install-dir reparse check | Reuse. Fix the source of the copy (§5.1). Replace the 3 s poll with `CM_Register_Notification` plus watchdog duties (§10) |
| UI decide bar in `inspector.rs` | Replace with the card plus Protection page (§11). Base capabilities on PnP IDs, with "device says" for fresh reads |
| `docs/RECOVERY.md` | Fix the log path; add BitLocker key and DriverDatabase notes (U) |

---

## Appendix: evidence index

- `C:\Program Files\notsobadUSB\gate.log`: four failed enables (01:53–02:13, "denied
  device installed anyway"), the layout experiments (02:22), and the 02:25 standalone
  PASS ("control got its driver in 0 ms", "denied device stayed without a driver for
  6000 ms", "allowlisted instance overrode the deny").
- `C:\Windows\INF\setupapi.dev.log`:
  - probe blocks at lines ~48432–48452, 49688, 50944, 52200 and in the 02:25 run;
  - the policy check section at line 48129: removable restrictions overridden by
    instance allows for BTHENUM, PCI TB, DISPLAY, SWD\PRINTENUM; "not applied to existing
    device" for USB phantoms and existing devices.
- While the 02:25 standalone test was running, `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`
  briefly held `AllowDenyLayered=1`, `DenyDeviceIDs=1` and `AllowInstanceIDs=1` with empty
  lists. It was deleted at 02:25:24 UTC (key last-write time), so no residue remained (V).
  A crash at that moment is exactly case S5/K2.
- `Get-PnpDevice`: 456 devnodes, 153 phantom. Phantom list in §3.1 (V).
- `icacls` of the build output: `Authenticated Users:(M)` (V). DLL names referenced by
  `notsobadusb.exe` vs the `KnownDLLs` key (V).
- Local `Registry.pol` touches only `DeviceInstall\Settings` (empty), so gpupdate does not
  overwrite `Restrictions` here (V).
