# Screenshots

Rendered from the app with fake demo data, so no real serials or paths show up:

```powershell
cargo build
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/overview.png --demo --view main
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/held.png --demo --view held
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/gate-card.png --demo --view gate
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/capture.png --demo --view capture
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/storage.png --demo --view stick --tab storage --fold
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/files.png --demo --view stick --tab files --fold
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/file.png --demo --view file --tab files --fold
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/packets.png --demo --view packets
```

`overview.png` is the main window with a device open. `held.png` is the alarm while a
keyboard is held (without admin rights). `gate-card.png` is a new device waiting at the
quarantine gate. `capture.png` is a Flipper-like keyboard held by the gate, with what it
tried to type captured.
`storage.png` is a flash drive held by the gate with its files listed through the capture
driver, laid out the way a USB worm leaves a stick. `packets.png` is the USB capture view. `files.png` is the Files tab of the same stick.
