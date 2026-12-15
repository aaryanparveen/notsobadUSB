# goodUSB: zero-trust USB on Windows 11 Home (enforcement, isolation, storage, network, firmware)

Status: research v1, 2026-12-15. Scope: enforcement, isolation and non-HID threats. HID heuristics and attack VID:PIDs are in `defense-sota.md`. Descriptor and storage IOCTLs are in `device-info-apis.md`.
Tags: **(V)** = verified on this machine. **(D)** = documented by Microsoft or the vendor. **(U)** = unverified, test it.

## 0. Facts verified on this machine

| Item | Result |
|---|---|
| Edition | Win11 Home Single Language 26300, `CoreSingleLanguage` (V) |
| gpedit / Windows Sandbox | Both absent (V). Sandbox is "not supported on Windows Home" ([MS](https://learn.microsoft.com/en-us/windows/security/application-security/application-isolation/windows-sandbox/)) |
| Hyper-V | **Installed anyway**: `Microsoft-Hyper-V-All` enabled, `vmms` running, `virtmgmt.msc` present (V). Unsupported on Home, so treat it as optional |
| Tools | gpupdate, pnputil, auditpol, schtasks, mountvol and diskpart are all present (V) |
| Device-install policy engine | `ntoskrnl.exe`, `newdev.dll` and `pnppolicy.dll` contain `DenyRemovableDevices`, `AllowDenyLayered`, `AllowInstanceIDs`, `Deny*Retroactive` (V). The task `\Microsoft\Windows\Plug and Play\Device Install Group Policy` runs as SYSTEM: a COM handler in `pnppolicy.dll`, triggered by a WNF state change (likely the GP-change notification) (V). `pnppolicy.dll` references `System\DriverDatabase\Policies` (V), probably the copy the kernel enforces from (U) |
| Removable-storage engine | `RemovableStorageDevices`/`Deny_Execute` appear in `ntoskrnl.exe` and `volmgr.sys`. `Deny_Read`/`Deny_Write` appear in `wpdbusenum.dll` (V) |
| AppLocker | The service exists (stopped); the cmdlets are missing (V). Enforcement is no longer edition-gated ([MS](https://learn.microsoft.com/en-us/windows/security/application-security/application-control/app-control-for-business/applocker/requirements-to-use-applocker)) |
| Kernel DMA Protection | `NtQuerySystemInformation(0xA9)`: available=1, in use=1. A Thunderbolt 4 controller is present. HVCI is on (V) |
| Raw disk, unelevated | `GENERIC_READ` on `\\.\PhysicalDrive0` or `\\.\C:` fails with error 5. 0-access opens succeed (V) |
| Defender | Real-time protection and Tamper Protection on. `MpCmdRun -Scan -ScanType 3 -File` works unelevated and returns exit 0 when clean (V) |
| AutoRun keys | `HKCU\...\CurrentVersion\Policies` is ReadKey for the user (CREATE_SUB_KEY or SET_VALUE fails with error 5). `...\Explorer\AutoplayHandlers` is user-writable (V) |
| WSL2 | Kernel 6.18.58.1. `USBIP_VHCI_HCD=m`, `USB_STORAGE=m`, `UAS=m`, `VFAT=y`, `EXFAT=m`, `UDF=y`, `ISO9660=y`, no NTFS3 (V). kali, docker-desktop and any new distro share one VM |
| SAN / automount | `SanPolicy=1` (OnlineAll). `NoAutoMount` unset (V) |

**Bugs in the current tree:**
- `src/hardening.rs` writes `NoDriveTypeAutoRun` under HKCU `Policies\Explorer` unelevated. That write fails here.
- `DESIGN.md`'s gate ("devnode disabled by the service") is racy: drivers install and start before a service reacts. The gate must be **pre-install policy** (§2.1).

## 1. Threat taxonomy beyond HID

| Threat | Real examples | Host software CAN | CANNOT |
|---|---|---|---|
| Storage lures | autorun.inf; LNK [CVE-2010-2568](https://nvd.nist.gov/vuln/detail/CVE-2010-2568) (Stuxnet), [CVE-2015-0096](https://nvd.nist.gov/vuln/detail/CVE-2015-0096), [CVE-2017-8464](https://nvd.nist.gov/vuln/detail/CVE-2017-8464) (KEV), [CVE-2018-8345](https://nvd.nist.gov/vuln/detail/CVE-2018-8345), [CVE-2019-1280](https://nvd.nist.gov/vuln/detail/CVE-2019-1280), [CVE-2020-0729](https://nvd.nist.gov/vuln/detail/CVE-2020-0729), [CVE-2020-1421](https://nvd.nist.gov/vuln/detail/CVE-2020-1421), [CVE-2025-9491](https://nvd.nist.gov/vuln/detail/CVE-2025-9491); `.library-ms` NTLM leak [CVE-2025-24054](https://nvd.nist.gov/vuln/detail/CVE-2025-24054) (KEV), [CVE-2025-24071](https://nvd.nist.gov/vuln/detail/CVE-2025-24071); RTLO and double extensions; hidden folders replaced by LNKs ([Raspberry Robin](https://www.microsoft.com/en-us/security/blog/2022/10/27/raspberry-robin-worm-part-of-larger-ecosystem-facilitating-pre-ransomware-activity/)) | Keep the volume away from Explorer; AutoRun off; deny execute; triage in a sandbox (§5) | Stop a user who copies a file out and opens it. USB files carry **no Mark-of-the-Web**, so SmartScreen and the [Office macro block](https://learn.microsoft.com/en-us/microsoft-365-apps/security/internet-macros-blocked) do not apply |
| Malicious FS image (kernel FS drivers) | [CVE-2014-4115](https://nvd.nist.gov/vuln/detail/CVE-2014-4115) fastfat; [CVE-2015-1769](https://nvd.nist.gov/vuln/detail/CVE-2015-1769) Mount Manager via USB (KEV); [CVE-2025-24984](https://nvd.nist.gov/vuln/detail/CVE-2025-24984) NTFS via USB (KEV); [CVE-2025-24985](https://nvd.nist.gov/vuln/detail/CVE-2025-24985) FAT and [CVE-2025-24993](https://nvd.nist.gov/vuln/detail/CVE-2025-24993) NTFS (exploited, via VHD); [CVE-2025-21180](https://nvd.nist.gov/vuln/detail/CVE-2025-21180) exFAT; [CVE-2026-142673](https://nvd.nist.gov/vuln/detail/CVE-2026-142673) FAT and [CVE-2026-50668](https://nvd.nist.gov/vuln/detail/CVE-2026-50668) NTFS (physical vector). NVD lists dozens of NTFS/FAT/exFAT CVEs in 2026. No recent udfs.sys CVE found | Prevent the mount (block the device, or keep the disk offline). Parse in user mode, sandboxed or in a VM | Make mounted volumes safe. Opening a **volume** for read mounts it ([MS](https://learn.microsoft.com/en-us/windows-hardware/drivers/ifs/how-the-volume-is-mounted)) |
| Hidden partitions, nested images | Second partition, tail data, `.iso`/`.vhdx` inside (the CVE-2025-24985 vector) | Compare the partition table with capacity; flag images | n/a |
| Emulated CD-ROM / mode switch | U3 sticks; "ZeroCD" modems ([usb_modeswitch](https://www.draisberghof.de/usb_modeswitch/)) | Block CDROM installs; re-gate every re-enumeration | Stop a switch the user approved |
| Rogue NIC (RNDIS/ECM/NCM) | [PoisonTap](https://github.com/samyk/poisontap): DHCP pushes `0.0.0.0/1` + `128.0.0.0/1` (beats the default route), works on a locked PC, poisons the browser cache. [LAN Turtle](https://shop.hak5.org/products/lan-turtle): Responder/WPAD | Block the NIC install; alert on new adapters or /1 routes (`NotifyRouteChange2`) | Undo DHCP once the NIC is up |
| CDC serial MCU | Pico/Arduino as ACM + HID | Block Ports and CDC | n/a |
| Reflashed controller | BadUSB ([SRLabs](https://srlabs.de/badusb/)), [Psychson](https://github.com/adamcaudill/Psychson) (Phison 2251-03 as HID + hidden partition) | Gate each function and each re-enumeration | Know the firmware. **Descriptors and serials are attacker-chosen** |
| Enumeration-time kernel bugs | [CVE-2013-1285/86/87](https://nvd.nist.gov/vuln/detail/CVE-2013-1285), [CVE-2016-0133](https://nvd.nist.gov/vuln/detail/CVE-2016-0133) usbstor, [CVE-2024-21339](https://nvd.nist.gov/vuln/detail/CVE-2024-21339) usbccgp RCE, [CVE-2024-21429](https://nvd.nist.gov/vuln/detail/CVE-2024-21429) hub RCE, [CVE-2024-21430](https://nvd.nist.gov/vuln/detail/CVE-2024-21430) UAS RCE, [CVE-2024-43449](https://nvd.nist.gov/vuln/detail/CVE-2024-43449) and [CVE-2025-24987](https://nvd.nist.gov/vuln/detail/CVE-2025-24987) usbvideo, [CVE-2026-72999](https://nvd.nist.gov/vuln/detail/CVE-2026-72999) hub, [CVE-2026-69469](https://nvd.nist.gov/vuln/detail/CVE-2026-69469) usbaudio, [CVE-2026-69490](https://nvd.nist.gov/vuln/detail/CVE-2026-69490) usbstor, [CVE-2026-125484](https://nvd.nist.gov/vuln/detail/CVE-2026-125484) usbser (all `AV:P`). Linux counterparts used by Cellebrite: [CVE-2024-53104/53197/50302](https://securitylab.amnesty.org/latest/2025/02/cellebrite-zero-day-exploit-used-to-target-phone-of-serbian-student-activist/) | Install policy keeps **function** drivers (usbccgp, hidclass, usbstor, uaspstor, usbvideo, usbaudio, usbser, FS) from loading | Protect xHCI and **usbhub3**, which parse the device, configuration, BOS, string and MS OS descriptors before any policy runs |
| DMA (TB/USB4 PCIe) | Drive-by DMA | Kernel DMA Protection is ON (V). Optionally `HKLM\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection\DeviceEnumerationPolicy=0` (block all incompatible devices; reboot; value name per [CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-dmaguard), U) | Boot-time DMA ([MS](https://learn.microsoft.com/en-us/windows/security/hardware-security/kernel-dma-protection-for-thunderbolt)) |
| USB Killer, juice-jacking | Surges; "chargers" that enumerate | Block installs | Electrical attacks. Use a galvanic isolator ([ADuM4160](https://www.analog.com/en/products/adum4160.html)-class) or a data blocker |

**Honest bottom line:** no user-mode product stops a malformed-descriptor exploit in usbhub3 or xHCI. Software can shrink the surface to "hub enumeration only"; patching covers the rest. Test goodUSB against hostile descriptors with a [Facedancer](https://github.com/greatscottgadgets/Facedancer).

## 2. Windows-native enforcement on Home

### 2.1 Device Installation Restrictions (the gate primitive)

**Home status:** the [CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-deviceinstallation) lists only Pro and above. A missing gpedit does not mean the policy is ignored: the evaluator and sync task exist here (§0), and third-party reports say the raw values work after `gpupdate /force` or a reboot. Still, **goodUSB must self-test, and never show "protected" if the test fails** (§6.2).

**Semantics** ([MS guide](https://learn.microsoft.com/en-us/windows/client-management/client-tools/manage-device-installation-with-group-policy)):
- `AllowDenyLayered=1` makes the most specific layer win: **Instance ID > Device ID > Setup class > Removable**. At the same layer, Deny wins.
- Device-ID rules match hardware **and compatible** IDs.
- `DenyUnspecified` is ignored under layered mode.
- Policies are non-retroactive: an **already-installed instance keeps working**. The `*Retroactive` flags also block installed matches. Microsoft warns that a retroactive deny on Disk or Net classes can brick the machine.

**A blocked device:**
- The hub still enumerates it. The USB devnode exists with hardware and compatible IDs, a zero class GUID, and no function driver (see Microsoft's [event 6423 sample](https://learn.microsoft.com/en-us/previous-versions/windows/it-pro/windows-10/security/threat-protection/auditing/event-6423): a HID touchscreen blocked at `USB\VID_04F3&PID_012D`).
- Descriptors stay readable through the hub IOCTLs (`device-info-apis.md` §3). Reading them on a blocked node is untested (U).
- Blocking a composite **parent** means usbccgp never loads, so the HID, storage or NIC children never exist (D: the guide's nested-tree scenarios).
- Forum posts report Device Manager Code 28 (U).
- `auditpol /set /subcategory:"Plug and Play Events" /success:enable` makes 6423 events log the instance ID, IDs and port.

**Recommended policy.** Everything goes under `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`. Each list is a DWORD flag with the same name set to 1, plus a same-named subkey holding REG_SZ values `"1"`, `"2"`, …:

| Value | Setting | Why |
|---|---|---|
| `AllowDenyLayered` | 1 | Instance allows override everything else |
| `DenyRemovableDevices` | 1 | Catch-all for the top node on external ports. The **hub** decides "removable" from ACPI port data, not the device |
| `DenyDeviceIDs` + list | `USB\COMPOSITE`, `USB\Class_01`, `_02`, `_03`, `_06`, `_07`, `_08`, `_09`, `_0A`, `_0B`, `_0E`, `_E0`, `_EF`, `HID_DEVICE_SYSTEM_KEYBOARD`, `HID_DEVICE_SYSTEM_MOUSE` | Child interfaces are not "removable"; this catches them and hubs. **No `USB\Class_FF`** (usbipd row) |
| `DenyDeviceClasses` + list | HIDClass `{745a17a0-74d3-11d0-b6fe-00a0c90f57da}`, Keyboard `{4d36e96b-e325-11ce-bfc1-08002be10318}`, Mouse `{4d36e96f-e325-11ce-bfc1-08002be10318}`, Ports `{4d36e978-e325-11ce-bfc1-08002be10318}`, WPD `{eec5ad98-8080-425f-922a-dabf3de3f69a}` | Backstop. **Not** Net, DiskDrive, CDROM or USB `{36fc9e60-…}`: those break Hyper-V/WSL vNICs, ISO/VHD mounts and hubs |
| `AllowInstanceIDs` + list | Snapshot of **every present devnode**, plus approvals | Internal and current devices stay updatable |
| `AllowDeviceIDs` + list | `USB\VID_80EE&PID_CAFE` (only with usbipd) | VBoxUsbMon rewrites captured devices to this ID with compatible ID `USB\Class_ff` ([VBoxUsbMon.cpp](https://github.com/VirtualBox/virtualbox/blob/main/src/VBox/HostDrivers/VBoxUSB/win/mon/VBoxUsbMon.cpp)) |
| `DenyDeviceIDsRetroactive`, `DenyDeviceClassesRetroactive` | 0. "Strict" mode: 1 | Strict re-gates phantom (previously installed) instances |
| `AllowAdminInstall`, `DenyUnspecified` | unset | |

**Apply without reboot:**
1. Write the values.
2. From SYSTEM, `schtasks /run /tn "\Microsoft\Windows\Plug and Play\Device Install Group Policy"`, then `gpupdate /target:computer /force` (U).
3. Confirm `[Device Installation Restrictions Policy Check]` in `C:\Windows\INF\setupapi.dev.log`, plus 6423 events.

**Approve:**
1. Add the instance ID and sync.
2. Retry the install with `CM_Reenumerate_DevNode(dn, CM_REENUMERATE_RETRY_INSTALLATION)` (needs SeLoadDriverPrivilege, [MS](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_reenumerate_devnode)). Alternatives: `pnputil /scan-devices /instanceid <id>`, or `IOCTL_USB_HUB_CYCLE_PORT` + `CM_Setup_DevNode(READY)`, which is how usbipd does it ([RestartingDevice.cs](https://github.com/dorssel/usbipd-win/blob/master/Usbipd/RestartingDevice.cs)).
3. The children appear blocked. Auto-approve only children whose interface class is in the configuration descriptor the user approved (Full, Storage-only or HID-only).

**Revocation:**
- Non-retroactive means an installed instance bypasses policy forever.
- So one-time approvals **uninstall the subtree on unplug** (`pnputil /remove-device <id> /subtree` or `CM_Uninstall_DevNode`). The next plug is re-checked.
- Persist approvals only for devices with a unique serial. Without one, the instance ID comes from the port, so any device with the same VID:PID on that port inherits the approval.

**Residual risk:** a device that clones the VID, PID, serial and interface layout of an approved or previously installed device is admitted. Record the IDs and a descriptor hash at approval, re-check on arrival, and disable and alert on mismatch. That only limits damage, so keep Keyboard Shield on.

**Lockout prevention:** snapshot first; dry-run mode; a setup step that plugs your keyboard and mouse into each port you use; a GUI that works with the mouse alone (OSK); never retroactive without a tested snapshot; warn desktop users whose only keyboard is USB.

**Recovery:**
1. With an allowed input device: GUI → Disable gate (UAC prompt).
2. Otherwise WinRE, which has its own registry, so USB keyboards work:
   - `reg load HKLM\X C:\Windows\System32\config\SOFTWARE`
   - `reg delete HKLM\X\Policies\Microsoft\Windows\DeviceInstall\Restrictions /f`
   - Also check `DriverDatabase\Policies` in the `config\DRIVERS` hive (U).
   - Device Encryption means the recovery key is needed (escrowed to the Microsoft account).

### 2.2 Storage controls

- **Removable Storage Access** ([CSP](https://learn.microsoft.com/en-us/windows/client-management/mdm/policy-csp-admx-removablestorage)): DWORDs `Deny_Read`, `Deny_Write` and `Deny_Execute` under `HKLM\SOFTWARE\Policies\Microsoft\Windows\RemovableStorageDevices\{53f5630d-b6bf-11d0-94f2-00a0c91efb8b}` (removable disks).
  - CD/DVD is `{53f56308-…}`; WPD is `{6AC27878-A6FA-4155-BA85-F98F491D4F33}`; everything at once is `RemovableStorageDevices\Deny_All=1`.
  - Settings are per class, not per device. The CSP says changes apply at reboot unless `RebootTimeinSeconds` forces one; measure replug behaviour (U).
  - `Deny_Execute` stops images, **not** scripts.
- **ASR rule `b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4`** "Block untrusted and unsigned processes that run from USB". ASR is available "on any edition … (for example, Windows 11 Home)" ([MS](https://learn.microsoft.com/en-us/defender-endpoint/attack-surface-reduction-rules-reference)). Enable with admin: `Add-MpPreference -AttackSurfaceReductionRules_Ids b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4 -AttackSurfaceReductionRules_Actions Enabled`. Currently unset (V).
- **Defender Device Control** needs MDE management ([MS](https://learn.microsoft.com/en-us/defender-endpoint/device-control-overview)). Not an option.
- **AppLocker** `%HOT%` deny rules are possible on Home, but there are no cmdlets and implicit-deny invites lockouts. Defer.

### 2.3 AutoRun and AutoPlay

| Value | Admin? | Effect |
|---|---|---|
| `HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\AutoplayHandlers\DisableAutoplay=1` | **No** (V) | AutoPlay UI off |
| `HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\NoDriveTypeAutoRun=0xFF` | Yes; the HKCU twin is read-only here (V) | AutoRun off for all drive types ([MS](https://learn.microsoft.com/en-us/windows/win32/shell/autoplay-reg)); restart Explorer |
| Same key: `NoAutorun=1` | Yes | Never execute autorun commands |
| `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\IniFileMapping\Autorun.inf` (Default)=`@SYS:DoesNotExist` | Yes | autorun.inf ignored completely ([CERT](https://kb.cert.org/vuls/id/889747)) |
| `HKLM\SOFTWARE\Policies\Microsoft\Windows\Explorer\NoAutoplayfornonVolume=1` | Yes | No AutoPlay for MTP devices |

Since Windows 7, `open=` is ignored on non-optical removable drives. Emulated CD-ROMs are still offered.

## 3. "Virtualize the USB reader"

| Option | Isolation | Home? | Admin | Host drivers avoided | Driven via |
|---|---|---|---|---|---|
| a) usbipd → WSL2 | Hyper-V VM, but guest root reaches the user's files (below) | Yes | bind yes, attach no | usbhub3 + VBoxUSB stub only, **with** §2.1 policy | `usbipd bind/attach/state`, `wsl -d goodusb-sbx -u root` |
| a') usbipd → dedicated Hyper-V VM | Strong: no 9p, no interop | Hyper-V present (unsupported) | Yes | Same | `usbip attach -r <host> -b <busid>` in the VM |
| b) Qubes sys-usb | Gold standard | No | n/a | Host never touches USB | Model only |
| c) Broker + LPAC parser | Process sandbox; host still runs usbstor, disk and partmgr | Yes | Service | FS drivers | Built in |
| d) Windows Sandbox / Hyper-V / VBox / VMware | Sandbox N/A on Home. Hyper-V has no client USB passthrough (Enhanced Session mounts on the **host**). VBox/VMware use their own filters after host enumeration | VBox/VMware | Install | Function drivers | Not recommended |
| e) USG / Armadillo / isolator | Physical | Yes | No | USG exposes only a sanitized keyboard, mouse or disk | Recommend for strangers' sticks |
| f) CDR (CIRCLean, Dangerzone) | Conversion | Dangerzone uses Docker Desktop (present) | No | n/a | Borrow the pipeline |

**a) usbipd-win:**
- Install: `winget install --exact dorssel.usbipd-win`. It adds a service, the CLI, and a firewall rule opening TCP 3240 to "all local subnets" ([WSL docs](https://learn.microsoft.com/en-us/windows/wsl/connect-usb)).
- `bind` only records the device; Windows keeps using it. **Attach** does the work ([ConnectedClient.cs](https://github.com/dorssel/usbipd-win/blob/master/Usbipd/ConnectedClient.cs)):
  1. `CM_Query_And_Remove_SubTree` (busy if Windows is using the device).
  2. A VBoxUsbMon CAPTURE filter on VID, PID, revision, class and port.
  3. A port cycle. The device re-enumerates as `USB\Vid_80EE&Pid_CAFE` and the VBoxUSB stub claims it.
- `bind --force` installs the stub permanently. `policy add --effect Allow --operation AutoBind --hardware-id VID:PID` lets a client attach an unbound device ([wiki](https://github.com/dorssel/usbipd-win/wiki/New-design:-policies)). `usbipd state` prints JSON ([wiki](https://github.com/dorssel/usbipd-win/wiki/Automation)).
- **Race:** without policy, Windows loads usbstor, the FS driver and HID drivers before any bind. With §2.1 policy the device waits driverless, so the stub is the first driver to reach it; that requires the `USB\VID_80EE&PID_CAFE` allow and no `Class_FF` deny. On detach the device returns with its real IDs and is blocked again (fail-closed). Bind and attach on a policy-blocked node are untested (U).
- **Run attach as the user**, never as SYSTEM: WSL is per-user. usbipd runs `wsl --distribution X --user root`, `modprobe vhci_hcd`, and **mounts drvfs even with automount disabled** ([Wsl.cs](https://github.com/dorssel/usbipd-win/blob/master/Usbipd/Wsl.cs)).
- **Caveats:**
  - One kernel serves all distros.
  - Guest root can mount drvfs, so a guest kernel exploit (Linux USB drivers have exploited bugs) roughly equals the user's file access.
  - `[interop] enabled=false` and `[automount] enabled=false` are enforced by the guest ([MS](https://learn.microsoft.com/en-us/windows/wsl/wsl-config)). They stop accidents, not root.
  - USB/IP has no authentication: restrict the firewall rule to the WSL subnet.
  - A compromised guest can send arbitrary URBs to VBoxUSB.sys.
- **Triage flow:**
  1. `wsl --shutdown`, then start only `goodusb-sbx` (minimal Alpine, `networkingMode=none` if acceptable).
  2. Attach the device.
  3. `mount -o ro,noexec,nodev,nosuid` (NTFS through userspace ntfs-3g).
  4. List and hash over stdout. Never execute anything.

**b) Qubes** ([docs](https://doc.qubes-os.org/en/latest/user/advanced-topics/usb-qubes.html)):
- USB controllers are PCI-assigned to `sys-usb`, so dom0 never parses descriptors.
- Input reaches dom0 only via the `qubes.InputKeyboard`/`InputMouse` `ask` policy.
- Block devices attach to a chosen qube.
- Windows can approximate "no driver until asked", "device lives in a VM" and an ask-policy for input. It cannot hide the controller from the host kernel (DDA is Server-only).

**c) Host parser without mounting:**
- Raw reads need admin (V; [CreateFile](https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew)).
- Read the **disk** (`\\.\PhysicalDriveN`), never a volume.
- Keep volumes unmounted:
  - `SanPolicy=3` or `san policy=offlineAll`: "no volume devices are surfaced … no file system can be mounted" ([MS](https://learn.microsoft.com/en-us/windows-server/administration/windows-commands/san)). It may not apply to RMB=1 flash media (U).
  - Or `mountvol /N`: no drive letters, but any open still mounts.
  - Superfloppy media read through PhysicalDrive may still mount (U).
- Crates:
  - FAT: `fatfs` 0.3.6, no `unsafe` in `src`.
  - NTFS: `ntfs` 0.4.0, `#![forbid(unsafe_code)]`, read-only ([repo](https://github.com/ColinFinck/ntfs)).
  - exFAT: no mature crate (`exfat-fs` 0.1.3), so write a small read-only walker.
  - ISO9660: `hadris-iso` 2.5.0. Partitions: `gpt` 4.1, `mbrman` 0.7.
  - Safe Rust can still panic, loop or exhaust memory, so sandbox anyway.
- **Sandbox** (windows-sys features `Win32_Security_Isolation`, `Win32_System_Threading`, `Win32_System_JobObjects`):
  1. `CreateAppContainerProfile` (or `DeriveAppContainerSidFromAppContainerName`).
  2. `SECURITY_CAPABILITIES { sid, no capabilities }`.
  3. `UpdateProcThreadAttribute` with:
     - `PROC_THREAD_ATTRIBUTE_SECURITY_CAPABILITIES`
     - `..._ALL_APPLICATION_PACKAGES_POLICY` = OPT_OUT (LPAC)
     - `..._CHILD_PROCESS_POLICY` = RESTRICTED
     - `..._MITIGATION_POLICY` (win32k off, no dynamic code, no remote or low-label images)
     - `..._HANDLE_LIST` (pipe ends only)
     - `..._JOB_LIST`
  4. `CreateProcessAsUserW(user token via WTSQueryUserToken, EXTENDED_STARTUPINFO_PRESENT)` ([MS](https://learn.microsoft.com/en-us/windows/win32/secauthz/implementing-an-appcontainer)).
  5. Job: `KILL_ON_JOB_CLOSE | ACTIVE_PROCESS(1) | PROCESS_MEMORY | JOB_TIME | DIE_ON_UNHANDLED_EXCEPTION`, plus `JOB_OBJECT_UILIMIT_ALL`.
  6. The broker serves only in-bounds `(lba, count)` requests, under a byte budget and a timeout.

**e) Hardware:** [USG](https://github.com/robertfisk/USG/wiki) has two processors with a restricted command set. It supports keyboard, mouse and storage, no downstream hubs, at USB 1 speed (about 1 MB/s). It stops BadUSB class tricks but "cannot protect you from viruses stored inside the drive's file system".

**f) CDR** ([CIRCLean](https://github.com/CIRCL/Circlean), [Dangerzone](https://github.com/freedomofpress/dangerzone)): documents are converted to pixels in a disposable sandbox and rebuilt. What goodUSB can borrow:
- Export only an allowlist of types.
- Re-encode images (decode, then write a fresh PNG).
- Hand documents to Dangerzone if it is installed.
- Never export executables, scripts, shortcuts or images.
- Add MOTW (`Zone.Identifier`, `ZoneId=3`) to exports so SmartScreen and Protected View apply.

## 4. Privileged architecture

| Process | Token | Role |
|---|---|---|
| `goodusb.exe --service` (installed once via UAC) | LocalSystem, session 0 | Policy keys, approvals, re-enumeration, usbipd bind, raw-disk broker, self-test, audit |
| GUI | Medium IL | Display, decisions, `usbipd attach --wsl`, WSL triage, Defender scans of exports |
| `--approve <nonce>` | Elevated through UAC | The only path that *loosens* security |
| `--parser` | LPAC AppContainer + job | Parses sectors, nothing else |
| `--shield` | User, or elevated through a logon task | LL keyboard hook |

**Pipe:**
- `CreateNamedPipeW(\\.\pipe\goodusb, PIPE_ACCESS_DUPLEX | FILE_FLAG_FIRST_PIPE_INSTANCE | FILE_FLAG_OVERLAPPED, PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_REJECT_REMOTE_CLIENTS, …)` with SDDL `D:P(A;;GA;;;SY)(A;;GRGW;;;<console-user-SID>)S:(ML;;NW;;;ME)`.
- Per connection: the client PID's session must equal the console session. `ImpersonateNamedPipeClient` → read the token's SID, integrity level and elevation type → `RevertToSelf`.
- The client checks `GetNamedPipeServerProcessId` against the service PID (stops squatting).
- Messages: length-prefixed, at most 64 KiB, `deny_unknown_fields`.
- Devices are **service-issued opaque handles**. Never accept instance strings, registry paths, file paths or commands.
- Commands:
  - Medium IL: `Status`, `List`, `Report`, `Block`, `Subscribe`.
  - Elevated token only: `Approve(h, Full|StorageRO|HidOnly, persist)`, `Revoke`, `SetHardening(fixed enum)`, `DisableGate`, `Recover`.
- Why elevation: a payload from a stick runs at medium IL and could otherwise approve its own HID or NIC. UAC's secure desktop resists `SendInput`, but UAC is not a security boundary ([MSRC](https://www.microsoft.com/en-us/msrc/windows-security-servicing-criteria)).

**Arrival in the service:**
- `CM_Register_Notification` with `CM_NOTIFY_FILTER_TYPE_DEVICEINSTANCE` + `FLAG_ALL_DEVICE_INSTANCES` → `DEVICEINSTANCEENUMERATED`, which fires for driverless nodes and needs no window ([MS](https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_register_notification); `defense-sota.md` §5).
- Fallback: `RegisterServiceCtrlHandlerExW` + `RegisterDeviceNotificationW(DEVICE_NOTIFY_SERVICE_HANDLE)` → `SERVICE_CONTROL_DEVICEEVENT`.
- Confirm with `EvtSubscribe` on 6423.

**Failure modes:**
- Policy persists in the registry and kernel, so a dead service is **fail-closed**: nothing installs and nothing can be approved.
- Set SCM restart actions.
- Uninstall and `--recover` remove only the values listed in `HKLM\SOFTWARE\goodUSB\Managed`, then sync.

**Tamper resistance (honest):** any admin can delete the keys or stop the service. Protected-process status needs Microsoft-signed ELAM. goodUSB resists physical attackers and medium-IL malware, not a compromised admin.

**Hook placement:**
- Not in the service: session 0 has its own session, window station and desktop ([MS](https://learn.microsoft.com/en-us/windows/win32/services/interactive-services)), and hooks are per-desktop.
- To see input to elevated windows, which UIPI hides, start `--shield` from a "Run with highest privileges" logon task, or use `uiAccess=true` (signed binary under Program Files).
- Keep it tiny: no GUI, no parsing.

## 5. File triage (in the sandbox, never through shell handlers)

**Flag:**
- `autorun.inf` (`open`, `shellexecute`, `icon`).
- `desktop.ini` (`CLSID`, `IconResource`, UNC paths).
- `.lnk`: target, arguments, padded arguments, icon pointing at a `.cpl` or UNC path.
- `.url`/`.website` (`file:`, `search-ms:`, `IconFile` UNC), `.scf`, `.library-ms`, `.searchConnector-ms`.
- Executables and scripts by **magic bytes**, not extension:
  - `MZ`/PE, ELF, `#!`
  - CFB `D0CF11E0`, ZIP with `vbaProject.bin`, `MSCF`
  - ISO `CD001`@0x8001, `conectix`, `vhdxfile`
  - PDF `/JavaScript`/`/Launch`
  - plus `.hta .js .jse .vbs .vbe .wsf .ps1 .bat .cmd .cpl .scr .pif .chm .one .xll .msix`
- Names: U+202E and other bidi controls (U+200E/F, U+2066–2069), double extensions, trailing dots or spaces, very long names.
- Hidden or system attributes, especially a hidden folder next to a same-named `.lnk`.
- Alternate data streams.
- Structure abuse: cluster loops, overlapping clusters, directory cycles, more than 100k entries, archives whose declared size exceeds the medium (read headers only).
- Timestamps in the future, at epoch 0, or identical across files.
- Partition table versus capacity mismatch.

**Defender:**
- `MpCmdRun.exe -Scan -ScanType 3 -File <path> -DisableRemediation` runs unelevated. Exit 0 = clean (V); 2 = threats ([MS](https://learn.microsoft.com/en-us/defender-endpoint/command-line-arguments-microsoft-defender-antivirus)). It needs a real path, so scan exports in a quarantine folder.
- In-memory buffers: `AmsiScanBuffer` or `IAmsiStream` ([MS](https://learn.microsoft.com/en-us/windows/win32/api/amsi/nn-amsi-iamsistream)). Works unelevated, but it is script-oriented.

**Hashes:** SHA-256 of every file, shown locally. Reputation lookups are hash-only and opt-in (a hash can identify a private document). Never upload files.

## 6. Recommendation

### 6.1 Layered modes

| Mode | Mechanism | Protects against | Does not protect against |
|---|---|---|---|
| **KEYBOARD SHIELD** (no admin) | LL hook settle and lock | Keystroke injection without a gate; cloned approved keyboards | Storage, NIC, DMA, kernel bugs; elevated windows unless elevated |
| **ZERO-TRUST GATE** (service + §2.1) | No function driver until the user decides after inspecting descriptors: **Full / Storage read-only / HID-only / Keep blocked**, one-time by default | HID, NIC (PoisonTap), CDC, storage and CD lures, mode switches, usbccgp/usbstor/usbvideo/usbaudio/FS bugs | usbhub3/xHCI bugs; instance clones; a user who approves everything |
| **SANDBOX READER** | Preferred: usbipd → Hyper-V VM or the `goodusb-sbx` WSL distro. Fallback: broker + LPAC parser on an offline disk | Host FS exploits, LNK and shell parsing | WSL guest root reaching user files; the USB storage stack in fallback; VBoxUSB bugs |
| **STORAGE HARDENING** | `DisableAutoplay` (no admin); `NoDriveTypeAutoRun=0xFF`, `NoAutorun=1`, IniFileMapping; ASR `b2b3f03d-…`; `Deny_Execute`; optional `Deny_Write` | AutoRun, executables run from the stick, writes | Scripts, files copied off first |
| **DMA / NET extras** | `DeviceEnumerationPolicy=0`; adapter and route watcher | Incompatible DMA devices; /1 route hijack (alert) | Boot-time DMA |

### 6.2 Implementation plan (smallest safe steps first)

1. Fix `hardening.rs`: keep `DisableAutoplay` in HKCU; move AutoRun to HKLM via the service.
2. Service skeleton: UAC install, hardened pipe, `CM_Register_Notification`, read-only reports. Then a **policy self-test**: add a temporary `DenyDeviceIDs` entry `goodUSB\SelfTest`, create a matching devnode with `SwDeviceCreate`, and expect 6423 or a blocked install. Clean up. Show "Gate unavailable" on failure (U: the mechanism).
3. Dry-run gate: log "would block" for a few days.
4. Gate on: write the snapshot allowlist, then the layered denies; sync and verify; ship the recovery doc and a WinRE script.
5. Approval flow: UAC helper → allow instance → retry install → scoped children → uninstall on unplug.
6. Storage hardening toggles.
7. Sandbox reader: v1 usbipd + firewall restriction + `goodusb-sbx` read-only listing; v2 dedicated Hyper-V VM; v3 LPAC parser (FAT, NTFS, then exFAT and ISO).
8. Export pipeline: allowlist, re-encode, MOTW, Defender scan.
9. Optional strict (retroactive) mode; `--shield` as an elevated logon task.

### 6.3 Do not do

- Do not disable devnodes *after* arrival and call it a gate. HID can type within about 25 ms.
- Do not use retroactive denies, or deny the `DiskDrive`, `Net`, `USB` or `HIDClass` classes, before the snapshot allowlist is tested. Never deny `PCI\CC_0C03` or root hubs.
- Do not use `DenyUnspecified` with layered evaluation, or put `USB\Class_FF` in `DenyDeviceIDs` (it kills the usbipd stub).
- Do not leave policy behind on uninstall or a failed enable. Do not auto-disable the gate on errors (fail-open).
- Do not take paths, instance strings or commands over the pipe. Do not let medium IL loosen anything. Do not run `wsl.exe` or the parser as SYSTEM.
- Do not open the stick's **volume** on the host (`\\.\E:`, `E:\`, `GetVolumeInformation`, thumbnails) in Sandbox mode.
- Do not leave the usbipd port open to the LAN. Do not triage in a WSL VM that also runs kali or Docker.
- Do not treat instance-ID allowlisting as identity. Do not auto-approve "the first keyboard when none is present".
