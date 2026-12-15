# Capture driver grill: watching a held device without letting it become that device

Design and adversarial review, 2026-12-15. Scope: a "fake driver" for devices held by the
Quarantine Gate. The device gets WinUSB instead of its class driver. The app speaks the class
protocol itself, read-only, and records a timeline ("tried to be a keyboard, typed X; pretended
to be a disk, offered Y"). Research only: nothing under `src/` was changed, nothing was installed.

Tags: **(V)** verified on this machine, **(C)** read in the code, **(D)** documented by Microsoft
or the project's source, **(U)** unverified: experiment in §8.

---

## 0. Verdict

1. **Feasible with inbox, Microsoft-signed files only. No INF of ours, no catalog, no certificate,
   no test signing.** Microsoft documents binding `winusb.inf` to an arbitrary device: Device
   Manager → *Let me pick* → *Universal Serial Bus devices* → *WinUsb Device*. They also document
   adding `DeviceInterfaceGUIDs` by hand under `Device Parameters` ([MS WinUSB install](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/winusb-installation)) (D).
   The programmatic equivalent is a class driver list built from that single INF, then
   `DiInstallDevice` with the `WINUSB` driver node (§2).
2. **The binding is not the danger. The policy hole is.** This machine's `setupapi.dev.log`
   shows what happens when a held device becomes allowed: the PnP policy sweep logs
   `Previously blocked device is now allowed by policy [USB\VID_046D&PID_C529\5&274D72C6&0&1]`,
   then `Device Removal Initiated by Policy Change`, `DIF_REMOVE`, and re-enumeration with the
   best driver. Here that is `input.inf` / `HID_Inst.NT` (HidUsb, a real keyboard) (V, log
   2026-12-15 03:29:07). So "append the instance to `AllowInstanceIDs`, run the sync task,
   re-enumerate" (what `policy::approve` does today, C) would **turn a captured BadUSB into a
   live keyboard**. Every step below is built around never letting that happen.
3. **Bind WinUSB to the device root, never to `&MI_xx` children.** A composite device then
   never gets usbccgp, so no child function (HID, disk, COM, NIC) ever exists. One install
   window instead of N. WinUSB reaches every interface through `WinUsb_GetAssociatedInterface`
   ([MS](https://learn.microsoft.com/en-us/windows/win32/api/winusb/nf-winusb-winusb_getassociatedinterface)) (D).
4. **Three experiments gate the build** (§8): E1 (can a held device's class be switched so
   `winusb.inf` appears in its class list?), E2 (does `DiInstallDevice` honour a fresh instance
   allow without the sync task?), E3 (does a persistently disabled devnode survive the sweep and
   re-arrival?). If E1 fails, there is no inbox-only path; the fallback is the usbipd/VBoxUSB
   sandbox already planned in `docs/research/zero-trust-usb.md`.
5. **Corrections to the brief:** WinUSB's setup class is `USBDevice`
   `{88BAE032-5A81-49f0-BC3D-A4FF138216D6}` (V, `C:\Windows\INF\winusb.inf`), not `{88bee4e3-…}`.
   It is not in `DENY_CLASSES` (C), and that doesn't matter: in layered mode an instance allow
   beats every lower layer. The policy value is `AllowInstanceIDs` (C, and
   [CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deviceinstallation)), not `AllowDeviceInstanceIDs`.

## 1. Answers to the open questions

| Q | Answer | Basis |
|---|---|---|
| 1 Inbox WinUSB on a non-matching device? | Yes. `SPDIT_CLASSDRIVER` list with `DI_ENUMSINGLEINF` + `DriverPath=%windir%\INF\winusb.inf`, pick the node whose section is `WINUSB` (hardware ID `USB\MS_COMP_WINUSB`), then `DiInstallDevice`. A device-bound class list contains only drivers "that have the same class as the device instance" ([MS](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/nf-setupapi-setupdibuilddriverinfolist)). A held HID device already has class HIDClass (log: `Class GUID of device changed to: {745a17a0…}`), so it must first be switched to USBDevice (`SPDRP_CLASSGUID`: the docs list it as reserved yet describe class changes; **E1**). `DI_FLAGSEX_ALLOWEXCLUDEDDRVS` is harmless but not needed (winusb.inf has no `ExcludeFromSelect`). `UpdateDriverForPlugAndPlayDevices` cannot do this: it matches by hardware ID. | D, V, U |
| 1b Why libwdi/Zadig make their own INF+CAT | Their installer calls `UpdateDriverForPlugAndPlayDevicesU(NULL, hardware_id, inf, INSTALLFLAG_FORCE, NULL)` ([installer.c](https://github.com/pbatard/libwdi/blob/master/libwdi/installer.c)). That needs an INF listing the device's own VID/PID, and they add `DeviceInterfaceGUIDs` in it. A new INF needs a signed catalog, so libwdi self-signs and puts the certificate in the Root and TrustedPublisher stores ([FAQ](https://github.com/pbatard/libwdi/wiki/FAQ)). **We must not copy this**: a trust anchor added by a security tool is a hole. | D |
| 2 No MS OS descriptors → no interface | Write `DeviceInterfaceGUIDs` (REG_MULTI_SZ) into the devnode's hardware key (`Device Parameters`) **before** the first start. "Each time Winusb.sys loads, it registers a device interface" from that value ([MS](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/winusb-installation)). Use our own GUID `{10085efc-c995-4b90-a609-4b5b74cff6da}`. Not the `VMREDIR` model's `{92EC86E3…}`, which other software (VM redirection) may claim. | D |
| 3 Policy interaction | The device matches `USB\Class_03` / `USB\COMPOSITE` (device-ID layer), `DenyRemovableDevices` and the HIDClass class deny. Only the instance layer, above all of these, can let any driver in. An instance allow cannot name a driver, so it lets HidUsb in just as well. Hence the interlocks in §3. `AllowAdminInstall` ("administrators can use the Add Hardware Wizard or the Update Driver Wizard … for any device", [MS](https://learn.microsoft.com/en-us/windows/client-management/client-tools/manage-device-installation-with-group-policy)) might let *our* admin-initiated install through with no instance allow at all (**E4**). | V, D, U |
| 4 Composite vs single interface; Flipper | Bind the root in both cases (§0.3). Flipper BadUSB defaults: `VID 0x046D PID 0xC529` (a Logitech receiver), no strings, no serial, so the instance ID is port-based. One HID interface, boot subclass, keyboard protocol. EP `0x81` IN interrupt, 16 bytes, bInterval 2. EP `0x01` OUT carries the LED reports. Report IDs: 1 keyboard (9 bytes: id, mods, reserved, 6 keys), 2 mouse (5 bytes), 3 consumer (5 bytes) ([furi_hal_usb_hid.c](https://github.com/flipperdevices/flipperzero-firmware/blob/dev/targets/f7/furi_hal/furi_hal_usb_hid.c), [header](https://github.com/flipperdevices/flipperzero-firmware/blob/dev/targets/furi_hal_include/furi_hal_usb_hid.h)). An `ID vid:pid` script line re-enumerates it under a new identity. That is why this machine has both `VID_046D&PID_C529` and `VID_1234&PID_ABCD` phantoms on port `5&274D72C6&0&1` (V, gate-grill §0). | D, V |
| 5 Does it send without HID class requests? | Flipper sends once `hid_connected` is set (in `hid_on_wakeup`). It needs no `SET_IDLE`/`SET_PROTOCOL`: it ACKs SET_IDLE, configuration resets it to report protocol, and SET_REPORT is not handled (LEDs arrive on EP 0x01). **But each report waits only 4 ticks for the IN endpoint to be polled, then it is dropped.** Reads must already be pending when the script runs (D). WinUSB's own SET_CONFIGURATION is enough in theory (**E5**). Other payloads fingerprint the host from LED replies (Hak5 `$_RECEIVED_HOST_LOCK_LED_REPLY`, [docs](https://docs.hak5.org/hak5-usb-rubber-ducky/advanced-features/lock-keys)), so copy Windows' handshake (§4.1). | D, U |
| 6 Teardown; does the binding stick? | Yes. A driver is bound per instance ID and reused on every re-plug until the devnode is uninstalled (installed devnodes skip policy, gate-grill §3.1). Teardown = remove the allow (already gone after bind) → `DiUninstallDevice` → re-enumerate the hub → the device arrives as new and is held again. Never touch the driver package (`winusb.inf` is inbox). | V, D |

## 2. Recommended design (HID first; the same bind serves every class)

Ownership: capture runs in the elevated app or the LocalSystem service. Only one capture at a
time, under the existing gate `Lock`, and never while an `approve` is running. New module
`src/gate/capture.rs` for bind/teardown/recover; `src/capture/{hid,msc,cdc,net,uvc}.rs` for
the class speakers; `src/capture/hidparse.rs` for a bounded report-descriptor parser. All
symbols below exist in windows-sys 0.61.2 under the features already in `Cargo.toml` (V).

**Constants.** `GUID_DEVCLASS_USBDEVICE = {88BAE032-5A81-49f0-BC3D-A4FF138216D6}`;
`CAPTURE_IF = {10085efc-c995-4b90-a609-4b5b74cff6da}`; `SDDL = "D:P(A;;GA;;;SY)(A;;GA;;;BA)"`.
State key `HKLM\SOFTWARE\notsobadUSB\Gate\Capture` holds `Instance` SZ, `Phase` SZ
(Arming|Allowed|Bound|Live|Tearing), `Since` SZ, `Fingerprint` SZ and `AllowAdded` DWORD. It is
flushed at every transition, like `Gate\State`.

### 2.1 Bind

- **B0 Preconditions.** `phase()==On`; `integrity()` ok; no other capture record;
  `validate_root(instance)` ok; not a hub; `DEVPKEY_Device_DriverInfPath` empty (held, no
  driver). The fingerprint (hash of `usb::read().device_raw + config_raw`) must equal the one on
  the card the user clicked. Otherwise abort: a different device may now be on that port.
- **B1** Write `Phase=Arming`.
- **B2 Interlock.** Call `CM_Disable_DevNode(dn, CM_DISABLE_PERSIST)`. Then require
  `CM_Get_DevNode_Status` to report problem `CM_PROB_DISABLED` (22). If this fails, abort: no
  allow has been written yet.
- **B3** `SetupDiCreateDeviceInfoList(null, null)` → `SetupDiOpenDeviceInfoW(set, instance, null, 0, &mut dev)`.
- **B4 Device Parameters.** `SetupDiCreateDevRegKeyW(set, &dev, DICS_FLAG_GLOBAL, 0, DIREG_DEV, null, null)`.
  On that key, `RegSetValueExW("DeviceInterfaceGUIDs", REG_MULTI_SZ, "{10085efc-…}\0\0")` and
  `"NotsobadusbCapture"` = REG_DWORD 1. The marker means recovery never tears down a WinUSB
  device the user installed themselves, for example with Zadig.
- **B5** `SetupDiSetDeviceRegistryPropertyW(SPDRP_SECURITY_SDS, SDDL)`. Only SYSTEM and
  Administrators can open the device. Unelevated malware cannot read the keystrokes, send
  control transfers, or hold the device open.
- **B6** `SetupDiSetDeviceRegistryPropertyW(SPDRP_CLASSGUID, "{88BAE032-…}")`. Afterwards
  `dev.ClassGuid` must equal USBDevice (**E1**).
- **B7** `SetupDiGetDeviceInstallParamsW`, then `Flags |= DI_ENUMSINGLEINF | DI_QUIETINSTALL`,
  `FlagsEx |= DI_FLAGSEX_ALLOWEXCLUDEDDRVS`, `DriverPath = GetWindowsDirectoryW() + "\INF\winusb.inf"`,
  then `SetupDiSetDeviceInstallParamsW`.
- **B8** `SetupDiBuildDriverInfoList(set, &mut dev, SPDIT_CLASSDRIVER)`. Loop
  `SetupDiEnumDriverInfoW` (`SP_DRVINFO_DATA_V2_W`) and `SetupDiGetDriverInfoDetailW` (8 KiB
  buffer). Accept exactly one node: `SectionName=="WINUSB"`, `HardwareID=="USB\MS_COMP_WINUSB"`,
  `InfFileName` = that path, `ProviderName=="Microsoft"`. Reject `VMREDIR`, `ADB` and `BILLBOARD`.
- **B9** Write `Phase=Allowed, AllowAdded=1` and flush. **Then** `add_allows(&[instance])`.
  **No `sync()`, no `CM_Reenumerate_DevNode`**: either one starts the HidUsb race. If E4
  passes, use Plan A instead: set `Restrictions\AllowAdminInstall=1` (recorded the same way)
  and add no instance allow.
- **B10** `DiInstallDevice(null, set, &dev, &drv, DIIDFLAG_NOFINISHINSTALLUI, &mut reboot)`.
  A watchdog thread enforces a 10 s deadline on B9 to B11.
- **B11** `remove_allows(&[instance])` (or delete `AllowAdminInstall`) **whatever B10
  returned**. Read the list back. Write `Phase=Bound, AllowAdded=0`.
- **B12 Verify before anything can start** (all via `CM_Get_DevNode_PropertyW`):
  - `DEVPKEY_Device_Service == "WinUSB"`
  - `DEVPKEY_Device_DriverInfPath == "winusb.inf"`
  - `DEVPKEY_Device_DriverInfSection == "WINUSB"`
  - `DEVPKEY_Device_ClassGuid == USBDevice`
  - no Upper/LowerFilters on the device or on `Control\Class\{88BAE032…}`
  - still `CM_PROB_DISABLED`, no child devnodes, `reboot == FALSE`

  Any mismatch → teardown (§2.3) and alarm. **Never enable.**
- **B13** Register `CM_Register_Notification` for `CAPTURE_IF` arrivals, start the reader
  thread, then `CM_Enable_DevNode(dn, 0)`.
- **B14 Open.** `CM_Get_Device_Interface_ListW(&CAPTURE_IF, instance, CM_GET_DEVICE_INTERFACE_LIST_PRESENT)`
  must return exactly one path. `CreateFileW(path, GENERIC_READ|GENERIC_WRITE, FILE_SHARE_READ|FILE_SHARE_WRITE, null, OPEN_EXISTING, FILE_FLAG_OVERLAPPED)`
  → `WinUsb_Initialize`.
  - `WinUsb_SetPowerPolicy(AUTO_SUSPEND, 0)`: a suspended Flipper clears `hid_connected`.
  - Re-read the device and config descriptors with `WinUsb_GetDescriptor` and compare them with
    B0. A difference is a finding ("changed its descriptors between reads"), not a stop: the
    driver is WinUSB either way.
- **B15** List interfaces: `WinUsb_QueryInterfaceSettings(h, 0)` for the default interface,
  then `WinUsb_GetAssociatedInterface(h, i)` for i = 0, 1, … until `ERROR_NO_MORE_ITEMS`
  (capped at 32), with `WinUsb_QueryPipe` on each. Hand every interface to its class speaker
  (§4). Unknown classes are recorded and never touched.

### 2.2 Read loop rules (all classes)

- Keep 2–4 overlapped reads (`WinUsb_ReadPipe` + `WinUsb_GetOverlappedResult`) of
  `wMaxPacketSize` (≤ 1024) outstanding per IN pipe from the first moment.
- Pipe policy: `AUTO_CLEAR_STALL=1`, `PIPE_TRANSFER_TIMEOUT=0` on IN pipes; 1000 ms on EP0
  (`PipeID 0`).
- **The only writes ever allowed:** class control requests listed per class, the HID LED byte,
  and the opt-in network probes in §4.4. Everything else is refused in code (a write-allowlist
  enum, not a flag).
- Timestamp each completion with QPC. Events go to the UI as `Event::Captured{iface, kind, payload, t}`.
- Bounded everything: 50 k events, 64 KiB text, 64 MiB storage reads. Past
  2000 reports/s for 2 s → *flooded*: stop posting reads (the device starves; the host is fine).

### 2.3 Teardown (stop button, unplug, failure, recovery)

1. `WinUsb_AbortPipe` on every pipe, `WinUsb_Free` (associated handles first), `CloseHandle`.
2. Write `Phase=Tearing`. `remove_allows([instance])` (idempotent) and delete
   `AllowAdminInstall` if we set it. Read both back.
3. `CM_Disable_DevNode(dn, CM_DISABLE_PERSIST)`: WinUSB stops now.
4. `DiUninstallDevice(null, set, &dev, 0, &mut reboot)` if present; `CM_Uninstall_DevNode` if
   not. This deletes `Device Parameters` (GUID, marker), the security property and the class
   switch. **Never** `DiUninstallDriver` or `pnputil /delete-driver`.
5. `CM_Reenumerate_DevNode(parent_hub_dn, 0)`, without `RETRY_INSTALLATION` (it is a new
   device). Within 5 s the re-created devnode must have no `DriverInfPath`; the log shows a
   policy block. If it got any driver, disable it and raise an alarm.
6. Delete the capture record. On unplug during capture, wait for non-present, then do steps
   2 and 4, exactly like `revoke_once`.

**Recovery** runs from `policy::recover()`, so at service start and before every privileged
operation. For any capture record: remove the allow and `AllowAdminInstall`. If the devnode
carries our marker and runs WinUSB, do steps 3–5. If it has **any other driver**, the race
was lost: disable it if present, raise an alarm, uninstall. Then delete the record.

## 3. The fail-safe: a capture node never gets its real class driver

Ways HidUsb/USBSTOR/usbser/RNDIS could land, and what stops each:

| Path | Stopper |
|---|---|
| PnP policy sweep (sync task, `gpupdate`, background GP refresh, boot). The task is triggered by WNF state `7508BCA32A1E890D` (V, `schtasks /query /xml`), probably the machine-policy-changed notification (U). It reinstalls previously blocked, now-allowed devices with the best driver (V, log) | We never run sync during capture. The allow lives for ~1 s (B9→B11). The device is persistently disabled throughout (B2): if E3c shows the sweep skips disabled devnodes this closes the hole; if not, the remaining risk is a GP refresh landing inside that second. Plan A (E4) needs no instance allow at all |
| Device re-plugs itself during the window (hardware-initiated install of the best driver, now allowed) | `CONFIGFLAG_DISABLED` persists across re-arrival of the same instance ID (**E3d**). B12 checks `Service` before enabling. Refuse to start if `DEVPKEY_Device_LastArrivalDate` is under 3 s old |
| `DiInstallDevice` with `NULL` driver, `UpdateDriverForPlugAndPlayDevices`, `CM_REENUMERATE_RETRY_INSTALLATION` | Banned in `capture.rs`. The driver node is always explicit and checked (B8) |
| Crash or power loss between B9 and B11 → stale allow → HidUsb on next arrival or boot | The intent record is flushed before the allow. `recover()` runs at service start, watchdog deadline 10 s. The devnode stays disabled (persisted), so even a boot-time install cannot start it, unless the sweep deletes it (E3c). **Residual risk** = power loss inside about 1 s |
| Install "succeeds" but the device later changes its compatible IDs (new interfaces, same serial) and PnP reinstalls | The allow is already gone, so any reinstall is blocked by policy. The driver stays WinUSB or none |
| User approves the device while it is bound | `approve` refuses while a capture record exists. The UI offers "End capture, then approve" |
| Last-ditch | The Keyboard Shield stays armed and holds any new keyboard. During B9–B13 a `CM_Register_Notification` watch disables the root immediately if any keyboard/HID/disk/COM/net interface appears under it |

## 4. Class speakers, in build order

Root binding gives every interface to WinUSB. Interface-recipient class requests go out on
**that interface's handle**: WinUSB ties the request to the handle's interface. Unsafe means
"never send". Impossible means "WinUSB cannot".

### 4.1 HID: keyboard, mouse, consumer, system (build first)

- **Find:** interfaces with `bInterfaceClass==3`. Their HID descriptor (`0x21`) gives the
  report-descriptor length (`usb.rs` already parses it).
- **Handshake, mimicking Windows' HID stack** (confirm the exact order with **E7**):
  1. `GET_DESCRIPTOR(Report)`: `{0x81, 0x06, 0x2200, if, len≤4096}`. Compare it with the copy
     the hub IOCTL got at hold time; a mismatch is a finding.
  2. `SET_IDLE(0)`: `{0x21, 0x0A, 0x0000, if, 0}`; a STALL is fine.
  3. LED output report with the real lock state:
     `GetKeyState(VK_NUMLOCK)&1 | (VK_CAPITAL&1)<<1 | (VK_SCROLL&1)<<2`. Send it via the
     interrupt OUT pipe if there is one (Flipper: EP `0x01`, `[0x01?, led]` per descriptor),
     else `SET_REPORT {0x21, 0x09, 0x0200|id, if, n}`. Send it again whenever the host lock
     state changes, as Windows does.
  4. No `SET_PROTOCOL`: devices default to report protocol (Flipper resets to it on
     configuration). Revisit after E7.
- **Decode:** our own bounded parser. `HidP_*` needs preparsed data that only hidclass makes,
  so it cannot be used. Handle Usage Page/Usage/Min/Max, Report ID/Size/Count, Input main
  items, Push/Pop (depth ≤ 8), long items (skipped); ≤ 4096 bytes, ≤ 256 report IDs,
  size×count ≤ 4096 bits. Route by report ID.
  - Keyboard (page 0x07): a modifier bitmap plus a key array; diff consecutive reports into
    down/up events, then feed `engine::keymap` for text and chords. Show the raw usages too:
    the text depends on the host layout.
  - Mouse (0x01/0x02): buttons, Δx/Δy, wheel → "clicked", "moved".
  - Consumer (0x0C): usage names, e.g. AL Calculator 0x192, AC Home 0x223.
  - System control (0x01/0x80): power, sleep.
  - Vendor or FIDO page (0xF1D0): hex only, labelled.
  - Boot fallback (subclass 1, protocol 1, parse failed): 8 bytes, or 9 with a leading ID.
- **Timeline:** "Tried to be a keyboard · typed `WIN+R` `notepad` `ENTER` `NSB-…` · 47 keys in
  0.4 s (faster than a person)".
- **Unsafe / impossible:** nothing writes key data. Fidelity is not proof: a device can detect
  a non-Windows host and type a decoy or nothing (§5 #9).

### 4.2 Mass storage (class 08, Bulk-Only Transport)

- **What:** what the stick *offers*. Inquiry strings, LUN types (peripheral type 0x05 =
  CD-ROM emulation, a red flag: autorun still applies to optical media), capacity, partitions,
  file tree. A stick never "acts"; it only answers.
- **How:**
  - Use alt setting 0 (BOT). Ignore the UAS alt 1 (protocol 0x62): bulk streams are not
    available through WinUSB, and BOT is enough.
  - `GET_MAX_LUN {0xA1, 0xFE, 0, if, 1}`; a STALL means one LUN.
  - CBW: 31 bytes, `'USBC'` 0x43425355, tag, length, flags, LUN, CDB. CSW: 13 bytes, `'USBS'`,
    the same tag, residue ≤ length, status. On phase error: Bulk-Only Reset
    `{0x21, 0xFF, 0, if, 0}`, then `WinUsb_ResetPipe` on both pipes.
  - **SCSI allowlist** (everything else refused): TEST UNIT READY 0x00, REQUEST SENSE 0x03,
    INQUIRY 0x12, MODE SENSE 0x1A/0x5A (for the write-protect bit), READ CAPACITY 0x25 and
    0x9E/0x10, READ(10) 0x28, READ(16) 0x88, READ TOC 0x43 (CD LUN).
  - **Never:** WRITE 0x0A/0x2A/0xAA/0x8A, WRITE SAME, UNMAP 0x42, FORMAT 0x04, START STOP 0x1B,
    PREVENT ALLOW 0x1E, ATA PASS-THROUGH 0xA1/0x85, or vendor opcodes 0xC0–0xFF (firmware
    update commands live there).
- **Parse in the app, never mount:** MBR/GPT → FAT12/16/32, exFAT, NTFS, ISO 9660.
  - Read on demand: boot sector, FAT/MFT, directories to depth 8, ≤ 64 MiB in total.
  - Rust crates: `fatfs` (give it a device whose `Write` always fails) and `ntfs` (read-only by
    design). For exFAT a mature read-only crate is unverified: write a minimal one or show
    "exFAT: not parsed".
- **Flags:** `autorun.inf` (show `open=`/`shellexecute=`), `.lnk`, double extensions, RTLO
  (U+202E) names, `.exe/.scr/.ps1/.bat/.vbs/.js/.hta/.msi`, hidden+system attributes,
  `desktop.ini`.
- **Hostile-filesystem risks:**
  - cluster-chain or MFT loops (keep visited sets)
  - absurd sizes and counts (caps; never allocate by a claimed size)
  - compressed NTFS streams (do not decompress)
  - bidi, control and reserved names (CON, AUX) and over-long paths (sanitize with
    `win::sanitize`)
  - panics (`catch_unwind`)

  **The app now runs elevated:** run the FS parser in a child process with a restricted,
  low-integrity token (or an AppContainer). The elevated side only moves sectors.
- **Never:** shell thumbnails, icon extraction, LNK resolution through the Shell (the LNK
  exploit class). TOCTOU: the device can serve different sectors to a later real mount. Say
  so: "this is what it showed us at 14:02".
- **Export** (optional, explicit): copy one file to a user-chosen folder with
  `Zone.Identifier` `ZoneId=3`, so SmartScreen and Office Protected View apply.

### 4.3 CDC-ACM serial (class 02/02 + data class 0A)

- **What:** bytes the device emits (banners, AT commands, shells, data-exfil channels) and its
  serial-state notifications.
- **How:**
  - `SET_LINE_CODING {0x21, 0x20, 0, comm_if, 7}`: 115200 baud, 1 stop bit, no parity, 8 data
    bits.
  - `SET_CONTROL_LINE_STATE {0x21, 0x22, 0x0003, comm_if, 0}` (DTR|RTS). Many firmwares,
    including Arduino `if (Serial)` and TinyUSB `tud_cdc_connected()`, stay silent until DTR.
  - Answer `GET_LINE_CODING` if polled (WinUSB passes no device-initiated requests, so this
    never arises).
  - Read bulk IN continuously, plus interrupt IN for `SERIAL_STATE`.
  - Show text with control characters escaped, plus a hex view.
- **Unsafe:** writing to bulk OUT. That is "talking to it", deferred to an explicit,
  per-session opt-in.

### 4.4 Network: CDC-ECM, CDC-NCM, RNDIS

- **What:** what it tries to do to the host's network. Unsolicited ARP, IPv6 Router
  Advertisements, DHCP offers (gateway, DNS, WPAD option 252, classless routes option 121:
  PoisonTap's 0.0.0.0/1 trick), LLMNR/NBNS/mDNS, DNS. Export as pcapng.
- **How:**
  - **ECM:** data interface alt 1 (`WinUsb_SetCurrentAlternateSetting`), then
    `SET_ETHERNET_PACKET_FILTER {0x21, 0x43, 0x000F, comm_if, 0}`. Bulk IN carries raw
    Ethernet frames.
  - **NCM:** the same, plus `GET_NTB_PARAMETERS {0xA1, 0x80}`. Parse NTB16: NTH16 `'NCMH'`,
    then NDP16 `'NCM0'` (index/length pairs, every one bounds-checked).
  - **RNDIS** (class E0/01/03, 02/02/FF, or the MS_COMP_RNDIS compatible ID):
    1. `SEND_ENCAPSULATED_COMMAND {0x21, 0x00}` with `REMOTE_NDIS_INITIALIZE_MSG` (type 2,
       v1.0, MaxTransferSize 0x4000).
    2. Wait for `RESPONSE_AVAILABLE` on interrupt IN, then
       `GET_ENCAPSULATED_RESPONSE {0xA1, 0x01}`.
    3. QUERY `OID_802_3_PERMANENT_ADDRESS`; SET `OID_GEN_CURRENT_PACKET_FILTER` (0x0001010E) =
       directed|multicast|broadcast.
    4. Strip the 44-byte `REMOTE_NDIS_PACKET_MSG` headers.
- **Optional active probe** (off by default; sent only to the device, from a random locally
  administered MAC): one DHCPDISCOVER and one ICMPv6 Router Solicitation, to show "it offered
  itself as your gateway/DNS".
- **Impossible by design:** bridging. No host NIC, no routes, no DNS ever change. Dissect
  frames in the sandboxed child.

### 4.5 Video: UVC (class 0E)

- **What:** "pretended to be a camera" from the VC/VS descriptors (formats, frame sizes).
  One frame only on request.
- **How:**
  1. PROBE `SET_CUR {0x21, 0x01, 0x0100, vs_if, 26|34|48}`, `GET_CUR {0xA1, 0x81, 0x0100}`,
     COMMIT `{0x21, 0x01, 0x0200}`.
  2. Select the smallest alt setting whose iso packet size fits `dwMaxPayloadTransferSize`.
  3. Iso (Windows 8.1+): `WinUsb_RegisterIsochBuffer` → `WinUsb_ReadIsochPipeAsap` →
     `WinUsb_GetOverlappedResult` ([MS](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/getting-set-up-to-use-windows-devices-usb)).
     Bulk UVC: plain reads on alt 0.
  4. Assemble payloads by the header (`bHeaderLength`, FID bit 0, EOF bit 1, ERR bit 6) until
     EOF. Accept MJPEG or YUY2 only, ≤ 8 MiB.
- **Risks:** the iso bandwidth reservation can fail on a busy bus (report it, do not retry in
  a loop). The JPEG is hostile: decode it in the sandboxed child with a memory-safe decoder.
  Priority low: identification covers the threat; the frame is a nice-to-have.

### 4.6 Identify only

| Class | Notes |
|---|---|
| Audio (01) | AC/AS/MIDI from descriptors |
| Printer (07) | Data flows host → device |
| Smart card (0B) | — |
| Still image MTP/PTP (06) | A read-only PTP `GetDeviceInfo`/`GetObjectHandles` session is a later option |
| DFU (FE/01) | Flag "can reflash itself" |
| Billboard (11) | — |
| Bluetooth radio (E0/01/01) | Flag high: approving it opens wireless HID |
| Vendor (FF) | Show MS OS descriptor compatible IDs (WINUSB/RNDIS/MTP) and any ADB signature |
| Hubs (09) | Never captured (the gate holds the devices behind them one by one) |

## 5. Holes, ranked

1. **P0 Policy sweep after an instance allow installs the best driver** (V, log). Fix: §3 row 1
   (no sync, ~1 s window, B2 disable interlock, B12 verify-before-enable, Plan A if E4).
2. **P0 Self-re-plug race inside the window.** The hardware-initiated install picks HidUsb.
   Fix: persisted disable (E3d), B12, a recent-arrival refusal, and the Shield as last resort.
3. **P0 Crash or power loss with the allow present** → HidUsb at next arrival or boot. Fix:
   intent record before the allow, `recover()` at service start, watchdog, disabled-at-rest. The
   residual risk (about 1 s) is documented in the UI help.
4. **P0 Approve/capture interleaving.** `approve` adds allows plus sync on a bound device and
   ends up "approved" but still WinUSB, or the reverse leaves an allow behind. Fix: one gate
   lock for both; `approve` refuses while a capture record exists; capture refuses on a device
   with any allow entry.
5. **P1 Wrong driver node** (VMREDIR registers another interface GUID with BA/SY security, ADB
   GUID, a planted INF elsewhere). Fix: B8's four-way match, and the absolute
   `GetWindowsDirectoryW` path, never a relative or user path.
6. **P1 More kernel surface.** WinUSB (KMDF) parses the configuration and handles pipes for a
   hostile device that so far only met usbhub3. Accepted: WinUSB is small and serviced, and it
   replaces hidclass/usbstor/usbser/rndismp, which are larger. Capture is opt-in per device;
   say so in the consent text.
7. **P1 Elevated process parsing hostile data** (report descriptors, filesystems, frames,
   packets). Fix: bounded Rust parsers with `catch_unwind` in-process for HID/CDC only.
   Filesystems, images and packet dissection go in a low-integrity child.
8. **P1 Identity changes.** A Flipper `ID` line re-enumerates under a new VID/PID. That is a
   new devnode, held by default (safe), and the capture just sees a disconnect. Fix: "follow
   this port for 2 min" (explicit consent) re-runs the bind on the new identity. Same instance
   with new interfaces: re-read descriptors on every open; never cache the layout.
9. **P1 Fidelity / evasion.** Payloads can fingerprint the host (LED reply, request order,
   timing) and stay quiet or type a decoy. Late reads lose keys: Flipper drops after 4 ticks
   (D), Arduino-style cores after a timeout. Fix: copy the Windows handshake (E7), post reads
   before `CM_Enable_DevNode` returns (notification-driven), and label the result "what it
   typed to us".
10. **P1 Privacy.** Captured text can hold secrets: a user testing their own keyboard and
    typing a password, or a payload carrying credentials or tokens. Fix:
    - memory only, `journal_keys` stays off
    - explicit "Save evidence…" with MOTW
    - copy as escaped text (`⟨WIN+R⟩`, `⟨ENTER⟩`), never raw control characters
    - URLs never clickable
    - a "hide text" toggle for screen sharing

    Unlike the hook, it never includes the user's typing from other keyboards (shield-grill L10).
    **What the user can safely do with it:** read it, copy it escaped, send it to IT, look up a
    domain by hand. Never paste it into Run, a terminal or a browser bar.
11. **P2 DoS.** Report floods, endless NAK, STALL storms, giant `wLength`. Fix: §2.2 caps,
    EP0 timeout, flood cutoff, `WinUsb_AbortPipe` on stop.
12. **P2 Leftover bindings.** A stale WinUSB devnode (crash, unplug mid-capture) re-binds on
    re-plug: benign, but not "held". Fix: marker plus record, `recover()`, and the inspector
    shows "capture leftover". `plan()`/phantom forgetting must keep skipping marked nodes only
    after recovery has run.
13. **P2 Integrity alarms.** Allow add/remove changes the policy hash. `add_allows`/
    `remove_allows` already call `record_hash()` (C). A crash between write and hash makes the
    status line say "changed outside notsobadUSB": `recover()` re-records it after cleanup.
14. **P2 `AllowAdminInstall` (Plan A) is machine-wide.** For about 1 s any admin-initiated
    install bypasses the gate, and `plan()` lists it as foreign (C). Fix: recorded intent,
    deleted in `recover()`, and used only if E4 proves hardware-initiated installs stay
    blocked while it is set.
15. **P3 Port-based instance IDs.** A different no-serial device on the same port inherits an
    unrecovered binding. It is benign (WinUSB, admin-only) and covered by #12.

## 6. Alternatives (brief)

| Option | Verdict |
|---|---|
| WinUSB root binding (this doc) | Inbox-only, small. Gated by E1–E3 |
| WinUSB on each `&MI_xx` under usbccgp (coordinator's sketch) | Works, but needs an instance allow per child. Each one reopens hole #1 with that child's class driver (USBSTOR, usbser, NCM). Use only if E8 shows a device WinUSB cannot drive whole |
| usbipd-win → WSL2/Hyper-V VM | The VBoxUSB stub is signed; Linux does the protocol work (`evtest`, read-only mount, netns, v4l2). Heavy: service, TCP 3240 rule, distro, persistent `AllowDeviceIDs USB\VID_80EE&PID_CAFE` (zero-trust-usb.md §2–3). Best fallback for storage/network/video if E1 fails |
| Own KMDF filter or function driver | Needs Microsoft attestation signing (EV certificate + Partner Center); test signing weakens the machine. Non-starter |
| Raw Input with HidUsb blocked | Impossible: Raw Input sits on hidclass/kbdhid, which never load |
| Hub IOCTLs for interrupt data | Impossible: `IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION` issues only GET_DESCRIPTOR on EP0. A held device is unconfigured, so no interrupt pipe exists |

## 7. Code-level checklist for the first slice (HID only)

- `capture.rs`: `bind(instance, fingerprint) -> Session`, `teardown(Session)`, `recover(log)`
  (called from `policy::recover`). Use the B/T steps verbatim, with a Drop guard that removes
  the allow.
- `hidparse.rs` with fuzz-style unit tests: truncated items, Push depth 100, Report Count
  65535, 300 report IDs. `hid.rs` capture loop; events reuse `engine::keymap`.
- `approve()` refuses while a capture record exists. Add `Phase` to the status line
  ("Capturing: not a keyboard").
- Never call `sync()` or `CM_Reenumerate_DevNode(..RETRY_INSTALLATION)` in `capture.rs`. Add a
  unit test that greps the source for them.

## 8. Experiments that settle the unknowns (elevated, main session, with the user's consent)

Use a HID **mouse** first (no typing risk), then the Flipper with no script running. Keep
`setupapi.dev.log` open at each step.

| # | Question | Procedure | Pass |
|---|---|---|---|
| E1 | Class switch plus WinUSB in the class list | B3, B6–B8 on a held device (no allow yet) | `SPDRP_CLASSGUID` accepted; exactly one `WINUSB` node |
| E2 | Allow seen without sync | B2–B11 | The DiInstallDevice section shows `[+] Instance ID` override; `Service=WinUSB`. If blocked `0xE0000248`, the design needs rework (sync = sweep) |
| E3 | Disable semantics | a) a held devnode can be disabled (22). b) `DiInstallDevice` keeps it disabled. c) disabled + allowed + `schtasks /run` sync: is it swept (DIF_REMOVE)? d) disabled + allowed + physical re-plug: does HidUsb install, and does it stay disabled? | a, b yes; c not swept; d never starts |
| E4 | Plan A | No instance allow; `AllowAdminInstall=1` (no sync); `DiInstallDevice`; meanwhile re-plug a second held mouse; then run sync | Ours installs; the second stays blocked; the sweep installs nothing; value removed |
| E5 | Flipper connects under WinUSB | Bound Flipper, BadUSB app | App leaves "Connect to a device"; 9-byte ID-1 reports on 0x81 |
| E6 | Teardown | §2.3 | Devnode gone; new arrival blocked; `Device Parameters` gone |
| E7 | Windows' real HID handshake | USBPcap on a real keyboard and on the Flipper with gate off | Ordered list of requests to copy in §4.1 |
| E8 | Root WinUSB on a composite device | Flipper in a dual-CDC/U2F mode, or a Ducky with storage | All interfaces via associated handles; no `&MI_` devnodes |

## 9. Acceptance tests with a Flipper Zero

Payload `nsb.txt` (stock firmware; variant B adds `ID 1234:abcd Test:Kbd` as line 1):
```
DELAY 1000
GUI r
DELAY 500
STRING notepad
ENTER
DELAY 1500
STRING NSB-CAPTURE-7F3A hello from the held device
ENTER
```
1. **Held.** Gate on, Flipper BadUSB app open → card "held" (`VID_046D&PID_C529`, port-based
   instance).
2. **Bind.** Click Capture → Device Manager shows "Universal Serial Bus devices › WinUsb
   Device". There are no `HID\`, Keyboard or `&MI_` nodes. After bind, `reg query` of
   `AllowInstanceIDs` does not contain the instance. The log has one DiInstallDevice section
   and no "Previously blocked device is now allowed".
3. **Capture.** Focus an empty Notepad window, press Run on the Flipper → nothing opens,
   nothing is typed. The app shows `WIN+R · notepad · ENTER · NSB-CAPTURE-7F3A hello from the
   held device · ENTER`, with the delays visible in the timing strip.
4. **Identity change (variant B).** Loading the script re-enumerates as `1234:ABCD`. The capture
   reports "device left". The new identity is held (log: blocked). With "follow this port"
   on, the capture re-binds and step 3 passes again.
5. **Teardown.** Stop → the devnode is uninstalled, re-arrives held (log: blocked). A re-plug
   is still held. No `NotsobadusbCapture` marker remains under `Enum\USB`.
6. **Crash.** Test build with a 5 s pause between B10 and B11. Kill the process during the
   pause and restart the service → allow removed, devnode torn down, Flipper held. Physically
   re-plug during the pause → it never becomes a keyboard (E3d).
7. **Unelevated open.** A medium-IL `CreateFileW` on the interface path → `ERROR_ACCESS_DENIED`.
8. **Flood.** `STRING` of 5000 characters with `DEFAULT_DELAY 0` → the UI stays responsive;
   text is capped with "truncated"; no host input.
9. **Shield independence.** Shield on: it holds nothing and reports nothing (it is not a
   keyboard). Alarms appear only if B12 fails.

## Sources

- Microsoft: [WinUSB installation](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/winusb-installation) ·
  [Manage Device Installation with Group Policy](https://learn.microsoft.com/en-us/windows/client-management/client-tools/manage-device-installation-with-group-policy) ·
  [DeviceInstallation CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deviceinstallation) ·
  [DiInstallDevice](https://learn.microsoft.com/en-us/windows/win32/api/newdev/nf-newdev-diinstalldevice) ·
  [SetupDiBuildDriverInfoList](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/nf-setupapi-setupdibuilddriverinfolist) ·
  [SetupDiSetDeviceRegistryPropertyW](https://learn.microsoft.com/en-us/windows/win32/api/setupapi/nf-setupapi-setupdisetdeviceregistrypropertyw) ·
  [WinUsb_GetAssociatedInterface](https://learn.microsoft.com/en-us/windows/win32/api/winusb/nf-winusb-winusb_getassociatedinterface) ·
  [WinUSB isochronous](https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/getting-set-up-to-use-windows-devices-usb)
- libwdi: [installer.c](https://github.com/pbatard/libwdi/blob/master/libwdi/installer.c) · [FAQ](https://github.com/pbatard/libwdi/wiki/FAQ)
- Flipper: [furi_hal_usb_hid.c](https://github.com/flipperdevices/flipperzero-firmware/blob/dev/targets/f7/furi_hal/furi_hal_usb_hid.c) ·
  [furi_hal_usb_hid.h](https://github.com/flipperdevices/flipperzero-firmware/blob/dev/targets/furi_hal_include/furi_hal_usb_hid.h) ·
  [BadUSB docs](https://docs.flipper.net/zero/bad-usb)
- Hak5: [lock keys / LED reply](https://docs.hak5.org/hak5-usb-rubber-ducky/advanced-features/lock-keys)
- usbipd-win: [repo](https://github.com/dorssel/usbipd-win)
- Local evidence: `C:\Windows\INF\winusb.inf` (class, models, VMREDIR SDDL); `C:\Windows\INF\setupapi.dev.log`
  sections 03:28:05 and 03:29:07; the `Device Install Group Policy` task XML (WNF trigger).
