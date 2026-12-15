<p align="center">
  <img src="docs/assets/wordmark.svg" width="520" alt="notsobadUSB">
</p>

# notsobadUSB

The best defence against a malicious USB device is of course hardware: a USB-to-UART
analyser between the device and the computer, so you can read everything it sends.
notsobadUSB gets close to that in software, on Windows 11.

Remember the Mr. Robot episode where USB sticks are dropped in a prison parking lot and a
guard plugs one into his work PC? That attack works because the computer trusts whatever the
device's descriptor says it is.

On plug-in, Windows asks the device for its descriptors: vendor and product ID, then a
configuration listing its interfaces. An interface with class 03, subclass 1, protocol 1 is
a HID boot keyboard, so Windows loads hidusb and kbdhid, and within a second the device can
type into whatever window has focus.

A Flipper Zero or a Rubber Ducky does this, and it can borrow a Logitech receiver's IDs while
it does. notsobadUSB answers it with a quarantine gate that keeps new devices from getting a
driver, and a keyboard shield for anything that gets one anyway.

## The quarantine gate

Windows already has a policy for this, the device installation restrictions under
`HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`. Turning the gate on
writes it, and every device plugged in at that moment goes into `AllowInstanceIDs` by its
exact instance ID.

Anything new runs into `DenyDeviceIDs`, `DenyDeviceClasses` and `DenyRemovableDevices`. The
ID list holds the USB classes a BadUSB would use (`USB\Class_01` to `03`, `06` to `0B`, `0E`,
`E0`, `EF`), `USB\COMPOSITE`, `USB\MS_COMP_MTP`, `USB\MS_COMP_RNDIS` and the generic HID
keyboard and mouse IDs. The class list holds HIDClass, Keyboard, Mouse, Ports and WPD.

`AllowDenyLayered` lets an allowed instance ID beat those denies, which is how an approval
works. `AllowDeviceClasses` lists only monitors and printers, so the removable rule skips them.

A new device enumerates as usual and gets no driver, so it can't type, click, mount or show
up as a network adapter. The app reads its descriptors from the hub with
`IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION`, which works without a driver, and shows what
the device claims to be.

The device's bar says Waiting, and its Allow menu offers read-only storage, keyboard and
mouse only, everything once, or everything for good. Everything for good needs a unique
serial number. Capture (below) sits next to it.

![A new device waiting for approval](docs/screenshots/gate-card.png)

Windows never runs the policy check again for a device it has installed before, so a BadUSB
plugged in last week would just get its old driver back. When the gate turns on, it
uninstalls remembered USB devices that aren't plugged in (`CM_Uninstall_DevNode`) so they
get checked like new ones. Trusted devices are kept.

While the gate is off, none of it is on the machine. The helper copy in Program Files, its
service and its log are created when the gate turns on and deleted when it turns off.

## Windows 11 Home

Microsoft documents these restrictions for Pro and Enterprise, and Home has no gpedit to set
them. They are plain registry values, and the PnP manager on Home enforces them. The app
applies them by running Windows' own `Device Install Group Policy` scheduled task. There is
no gpupdate step.

The gate checks this every time it turns on. It creates test devices with `SwDeviceCreate`: a
control that should install, one with a denied hardware ID, one with a denied compatible ID,
one flagged removable, and one with a denied ID whose instance is allow-listed.

A block only counts when `C:\Windows\INF\setupapi.dev.log` shows the policy block for that
device with error `0xE0000248`. If any test device gives the wrong result, the gate puts the
previous policy back and stays off.

This is that log on a Windows 11 Home Single Language machine (build 26300) when a Flipper
Zero posing as a Logitech receiver (046D:C529) was plugged in with the gate on:

```
>>>  [Device Install (Hardware initiated) - USB\VID_046D&PID_C529\5&274d72c6&0&1]
>>>  Section start 2026/12/15 04:18:25.148
     pol: {Device installation policy check [USB\VID_046D&PID_C529\5&274d72c6&0&1]} 04:18:25.208
!!!  pol:      The device is explicitly restricted by the following policy settings:
!!!  pol:      [-] Removable devices are restricted
!!!  pol:      [-] Restricted hardware or compatible ID: USB\Class_03
!!!  pol:      [-] Restricted setup class of selected driver: {745a17a0-74d3-11d0-b6fe-00a0c90f57da}
     pol: {Device installation policy check [USB\VID_046D&PID_C529\5&274d72c6&0&1] exit(0xe0000248)}
!!!  dvi: Installation of device is blocked by policy. Error = 0xE0000248
<<<  [Exit status: FAILURE(0xe0000248)]
```

The policy on the same machine, in Registry Editor:

![The Restrictions key with the six policy values set to 1](docs/evidence/registry-restrictions.png)

![The DenyDeviceIDs list written by the gate](docs/evidence/registry-deny-ids.png)

## Watching a quarantined device

A device the gate is holding can be put under a capture driver to see what it tries to do.
The app makes Microsoft's inbox WinUSB driver (`winusb.inf`) the device's driver: the
device is switched off with a persistent disable, its setup class becomes USBDevice, and
`DiInstallDevice` installs the generic WINUSB node while the instance ID sits in
`AllowInstanceIDs` for about half a second. No policy sync runs in that window, because a
sync lets Windows reinstall the best driver, which for a keyboard is the real HID one.

Before anything reads from it, the app checks the result: the service has to be WinUSB and
no child device may exist, since a HID driver would create HID collections under it. If
either check fails, the device is switched off again and the capture stops. On a Flipper
Zero (046D:C529) on Windows 11 Home 26300 the install went through the instance override
and `DiInstallDevice` started the device straight away, under WinUSB only.

The app then opens the device through WinUSB, reads each HID interface's report descriptor
over EP0 to find the keyboard and mouse report IDs, and reads every interrupt and bulk IN
endpoint. Keyboard reports are decoded into what the device tried to type, for example
`[WIN+R]notepad[ENTER]`, and none of it reaches Windows; the log scrolls through all of it and
copies with one click. The only thing ever written to a keyboard is the lock-light test
described below. With the setting on, this starts by itself when the gate holds a new
keyboard or flash drive.

Under capture Windows sees a "WinUsb Device", so the verdict reads the interfaces the device
declares, whatever driver is on it, and adds what the capture sees as it happens: keys typed,
Alt+numpad codes that spell a payload whatever the keyboard layout, Win+R and other launch
shortcuts, the payload itself (hidden PowerShell, download cradles, Defender tampering,
credential theft, exfiltration). The badge, the device list, the Overview, the Dump and an
export all show that same verdict, and it never drops because of what was seen.

![A Flipper held by the gate, its keystrokes read through WinUSB](docs/screenshots/capture.png)

A flash drive says nothing until the host asks, so for a mass-storage interface (SCSI over
Bulk-Only Transport) the capture asks. It sends INQUIRY, TEST UNIT READY, REQUEST SENSE,
READ CAPACITY and READ, and nothing else: the command set in `src/gate/msc.rs` has no way to
express a write, a format or a vendor command. The app then reads the partition table and
the file system itself (FAT12/16/32, exFAT, NTFS) and lists every file, while Windows
mounts nothing. Files a USB worm leaves come first: shortcuts, scripts, executables,
`autorun.inf`, double extensions like `invoice.pdf.exe`, names with a right-to-left
override, and hidden folders at the root. Finding them raises the device's verdict, since
its descriptors alone can look perfectly clean.

Scan with Defender, a button of its own (nothing is scanned until it is pressed), has the
same reader copy the stick's files out, read-only and whole, into a fresh folder only
administrators can open, mark each as coming from the internet, and have Microsoft Defender
scan them with remediation off. A file real-time protection removes as it is written counts
as a detection. The copies stop while the system drive still has room (8 GiB or a tenth of
what was free), and the folder is deleted afterwards. Right-click scans only the files you
pick.

![A flash drive held by the gate, its files listed without mounting it](docs/screenshots/storage.png)

The Files tab is that listing as a file browser. One toolbar holds the volume (its name goes
back to the root, the arrow beside it picks another; a hidden partition shows as "+1
hidden"), the path, Find, View (hidden, system and deleted entries) and Scan with Defender.
Folders sort by name, size or date, and every entry of a folder is listed, up to two million
on a volume.

Opening a file shows its properties on the left, laid out like the Properties tab: path, all
three times, its attributes in words, its flags (their meaning on hover), its alternate data
streams, Defender's result, and what its first bytes say it is, so a .pdf that is really a
program is named as such. Its content is on the right as text or hex, only the lines that
fit. Deleted files are read too, from what is still where their data was: on FAT the chain
is gone, so the data is read as one run from the first cluster; exFAT keeps the chain; NTFS
keeps the record with its runs or the data itself.

Ctrl and Shift select, Ctrl+A takes the folder. Right-click exports the selection or scans
it with Defender. An export asks where to save (one file Save As, several a folder that
keeps their folders), copies each file whole with no size limit, writes it as
`<name>.partial` and names it only once every byte has arrived.

![The Files tab of a held stick: a hidden partition, an ADS payload and a deleted dropper](docs/screenshots/files.png)

![A file opened in the Files tab: a program named like a PDF, its stream and its first bytes](docs/screenshots/file.png)

A held stick can also be formatted from there, without Windows ever mounting it. After the
reader has listed a disk unit, the helper offers it with a one-time code; Format asks you to
type ERASE and a label, then the helper checks the code, re-reads the unit's identity and
size, and writes a fresh MBR and FAT32 through a separate set of commands (WRITE and
SYNCHRONIZE CACHE only, apart from the read-only ones). It reads every written block back,
probes for a fake capacity, lists the unit again and says whether all of that verified.
Formatting erases what a device shows; a malicious device's firmware can ignore writes or
keep hidden storage, so a format never makes it trustworthy, and it stays held at the gate.

The same driver speaks the other classes a BadUSB likes to pose as, each with its own closed
set of requests:

- Serial ports (CDC ACM): line coding and DTR are set, then whatever it prints is shown.
  Nothing is written to it.
- Network adapters (CDC ECM, NCM and RNDIS): the packet filter is set, then every frame it
  sends is decoded. A USB device that hands out DHCP leases, routes like PoisonTap's
  `0.0.0.0/1` and `128.0.0.0/1`, router advertisements or a WPAD proxy is flagged. Then it is
  probed for about 15 seconds over its own USB link, never anything else: the driver asks it
  for an address the way Windows does, asks LLMNR and NetBIOS for a name that doesn't exist
  (an answer is Responder-style poisoning), asks its DNS for a random name (an answer is
  wildcard DNS), knocks on ports 22, 23, 80, 443, 445, 1471 and 8080 (a "network adapter"
  with SSH or a web interface is a computer), and watches for scans of this PC. About 16
  frames in all; a DNS server inside the device may still forward the random name upstream.
- Cameras and phones (PTP and MTP): device info, storages and the file tree, with read-only
  operations only.
- Emulated CD-ROMs, the old way to put an autorun launcher on screen: listed with the ISO 9660
  and Joliet reader over the same READ commands.
- Media, launch and power keys (consumer and system control reports), which a payload can
  use to open a command line or put the machine to sleep.

Some checks need more than watching, so the capture also probes:

- Descriptors are read again, twice and at different lengths, and compared with the copy the
  hub read at plug-in; every string slot is swept in every language the device lists, for
  strings no descriptor mentions and names that change with the language.
- Keystrokes are timed: how long each key is held, how evenly they come, whether Shift
  arrives in the same instant as the key, and how soon after connecting it starts typing.
  A keyboard that has gone quiet gets its Caps, Num and Scroll Lock lights switched in turn;
  payloads wait for exactly that, and a real keyboard never types because a light changed.
  Those LED reports are the only thing ever written to a HID device.
- A stick's partition table, boot sectors, file-system data and the first cluster of every
  program-like file are read a second time, in reverse order, right away and after a pause;
  a stick that serves a scanner one thing and something else later is caught.

Stop, quitting the app or unplugging the device tears it down: WinUSB is uninstalled, the
hub is re-enumerated and the device comes back blocked by the gate. A record in the
registry, written before the instance is allow-listed, lets the app clean up after a crash.

## USB capture

The USB capture button at the bottom left opens a packet view of everything the capture
driver exchanges with quarantined devices: the descriptor requests and replies, the HID
report descriptor and every report a device sends. Each packet has a performance-counter
timestamp, so captures of several devices line up.

![The packet view with a Flipper's descriptors and keystrokes](docs/screenshots/packets.png)

The list shows number, time, device, endpoint, protocol, length and a decoded summary.
Picking a packet shows its fields (setup packet, descriptor contents, keyboard report) and
a hex dump. Clicking a device on the left narrows the view to it, the filter matches words
in the summary and bytes, and Esc goes back. Save .pcap writes the packets shown as a
Wireshark file with the USBPcap link type (249).

Export on a device's capture saves a report where you choose: its verdict and reasons and
what it did as JSON, its packets as a .pcap and what it typed as text. Every export is
written as the app runs elevated: the folder must be the one you picked with no link on the
way, every file is created new and checked for where it really landed before anything is
written, and nothing is ever written through a junction someone planted there. Exports are
the only copies that outlive the app; its own logs are deleted when it closes.

## The keyboard shield

The shield is for anything that gets a driver anyway, for example while the gate is off. It
uses a low-level keyboard hook (`WH_KEYBOARD_LL`) and device-arrival notifications. Without
admin rights it adds `WH_MOUSE_LL` and blocks the mouse during a hold.

When an untrusted keyboard or mouse shows up, the shield switches that whole USB device off
with `CM_Disable_DevNode`, which is what Disable device in Device Manager does. Your own
keyboard and mouse keep working. If the device is yours, click Allow and it comes back on.

It also watches timing. A modifier and a key within 4 ms of each other came in one USB
report, which is how a script sends Win+R, so that key never reaches Windows. Gaps under
20 ms between keys, a rhythm that is too even, or keys held for under 15 ms look like a
script too, and the shield blocks the typing and locks Windows.

![A Flipper Zero held by the shield, with the keys it tried to type](docs/screenshots/held.png)

What a device typed stays in memory, where the app shows it. The log only notes that
something happened, and it is deleted when the app closes.

## Inspecting and trusting devices

Click a device in the list to see everything it reports: descriptors, the HID report
descriptor, its driver stack, and storage and network details. Clicking any value copies it.
The Dump tab lists every field the app has for the device; Ctrl+F filters it and Copy all
copies every section. Findings are red there and open to say what they mean.

Vendor and product names come from the USB ID list (`data/usb.ids`, from linux-usb.org,
the same list devicehunt.com shows). A registered name says who owns the ID, never who made
the device, so the verdict uses it as evidence: a keyboard whose ID is registered to a flash
drive or a webcam, a vendor ID nobody registered, or a well-known brand's ID next to some
other maker's name.

Every device is named from all it gives before a driver loads: the class codes of its
interfaces, a table of about 3,000 chip and tool IDs (`data/chip_ids.tsv`, from Linux driver
ID tables, tool udev rules and vendor repos: Wi-Fi, Ethernet and USB-serial chips, radios,
debug probes, Bluetooth, phones in service modes, injectors and their bootloaders), and the
words in its names. Wi-Fi cards, serial bridges and most attack tools use vendor-specific
codes that say nothing; a device nothing identifies is Unidentified and held at Caution, never
called harmless. An ID only ever names a device: the Flipper's BadUSB app borrows a Logitech
ID, and the Key Croc copies the keyboard it sits behind.

Phones are named as phones or tablets in their ordinary modes (MTP, PTP, an iPhone's sync
channel), which can't type or route traffic. USB tethering shows up as the network adapter it
is, a phone presenting a keyboard is a keyboard, and ADB, fastboot, Qualcomm EDL, Samsung
Odin and MediaTek preloader modes are a phone in debug or download mode.

Beyond what it is, the verdict looks for what doesn't add up. From the descriptors: Linux
gadget defaults left in place, fingerprints of injection frameworks and maker libraries under
another brand's ID, a known chip's ID presenting a keyboard, look-alike letters or hidden
characters in its names, a "mouse" whose report descriptor types, keys hidden in vendor
collections, report descriptors that break the HID rules, alternate settings and extra
configurations that switch on other functions, WebUSB landing pages, power and speed it can't
have. Across devices: a device that comes back on the same port as something else within
seconds (a bootloader handing over to its program, or a role switch), and a serial number
seen under another ID. From a capture: what it typed (Alt+numpad codes, Run boxes, hidden
PowerShell, download cradles, Defender tampering), a disk smaller than its name promises or
answering as Linux's file-storage gadget, brands that disagree between the USB chip and the
disk, and the default networks of known implants. The verdict is recomputed as these arrive,
and every finding opens in the Dump to say what it means.

![The main window with a USB device open in the inspector](docs/screenshots/overview.png)

Right-click a device to trust it, untrust it or remove it from the list. Trust covers the
functions the device has when you trust it, and it is saved only for a device with a unique
serial number. Untrust drops the saved trust, its functions and its pin, and the next
arrival is treated as new.
Without one, anything reporting the same IDs on that port looks identical, so trust lasts
until the device is unplugged.

A serial number is just a string the device reports, and a BadUSB can copy yours. So trust
also pins the device: a SHA-256 of its device and configuration descriptors, read from the
hub. When a trusted device is plugged in, the app reads those descriptors again as soon as
Windows enumerates it, before its keyboard has a driver. If they differ, or can't be read,
its functions count as new: the shield switches it off or holds it, and the inspector says
it is not the device you trusted. Trust it again to accept a firmware update. A clone that
copies every descriptor byte still passes; only hardware can tell those two apart.

## Building it

You need Rust 1.86 or newer and the Visual Studio Build Tools with the C++ workload.

```powershell
cargo build --release
.\target\x86_64-pc-windows-msvc\release\notsobadusb.exe
```

It runs as admin, with one UAC prompt at start. That lets it switch devices off, run the gate
and see keys going to elevated windows.

| Flag | What it does |
|---|---|
| `--disarmed` | Start without the shield, just to look at devices |
| `--tray` | Start in the tray |
| `--gate status` | Show whether the gate is on |
| `--gate plan` | Show what turning the gate on would do |
| `--gate install-then enable` | Turn the gate on (admin) |
| `--gate disable` | Turn the gate off and remove everything it installed (admin) |
| `--gate selftest` | Check that Windows enforces the blocking here, then undo it (admin) |

## Testing it with a Flipper Zero

[tests/badusb/](tests/badusb/) has harmless BadUSB scripts that open Notepad and type a
marker such as `NSB-T1 GOT THROUGH`. If a marker shows up, something got past.

## Recovery

Unplug the device. Ctrl+Alt+Del always works, because the hooks can't touch the secure
desktop. `--gate disable` turns the gate off, and [docs/RECOVERY.md](docs/RECOVERY.md)
covers the rest, including undoing it from Windows recovery.

## What it can't stop

This is software on the machine it protects, so it runs after the parts of Windows that
talk to the device first. A hardware USB firewall such as USG sits between the device and
the computer and only ever forwards a small, safe subset of USB, which software can't match
in three places:

- Enumeration happens before any check. Windows' USB stack reads the descriptors and gives
  the device an address before policy or app is involved, so a device that exploits a bug in
  that code wins regardless.
- Identity is whatever the device reports. IDs, serial numbers and, with enough effort,
  every descriptor byte can be copied. The gate and the descriptor pins raise the bar; they
  can't tell a perfect clone from the original.
- With only the shield on, a new device gets its drivers while the shield decides. Keys are
  held from the moment Windows enumerates it, so it can't type in that window, but a fake
  network adapter or drive gets its driver. With the gate on there is no such window.

It also can't stop hardware that fries the port, malware that is already running, or
anything you allow. A stick you allow read-only is safe from writes, not from the files you
open on it.

## TODO

- The sandbox's first real run. The fourth layer, off by default, is written: a device the
  gate holds goes to a disposable Hyper-V VM, usbipd-win shares it over USB/IP on an
  internal-only virtual switch, the VM's Linux kernel loads the real drivers, and an agent
  inside (`sandbox/agent`) records what happens and streams it back over a serial pipe. That
  is how a vendor-specific chip such as a Wi-Fi card can be watched working, which the
  capture's class drivers can't do. It hasn't run against a device yet. A Windows guest is
  the option for payloads that fingerprint the OS before they type.
- A device that never touches the PC. Controller passthrough (Discrete Device Assignment)
  would keep Windows from enumerating anything plugged into a dedicated USB controller, but
  the hypervisor refuses it on every client edition: on this Windows 11 Home it assigns the
  controller and then stops at `0xC035001E` ("a hypervisor feature is not available to the
  user"), also with the IOMMU boot policy forced on, and Microsoft documents DDA for Server
  only. The way around it is off the PC: a Raspberry Pi as the USB host, running the same
  Linux agent and sending its findings to the app over the network (not USB gadget mode, so
  a compromised Pi can't become a USB device itself). It also takes any electrical attack in
  the PC's place.
- A VirtualBox backend for the sandbox on machines without Hyper-V (Home doesn't officially
  have it): a catch-all USB filter holds every new device for the VM before any default
  driver, with the gate keeping class drivers off.
- An installer.
