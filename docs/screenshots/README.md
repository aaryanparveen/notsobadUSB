# Screenshots

Rendered from the app with fake demo data, so no real serials or paths show up:

```powershell
cargo build
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/overview.png --demo --view main
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/held.png --demo --view held
.\target\x86_64-pc-windows-msvc\debug\notsobadusb.exe --shot docs/screenshots/gate-card.png --demo --view gate
```

`overview.png` is the main window with a device open. `held.png` is the screen while a
keyboard is held. `gate-card.png` is a new device waiting at the quarantine gate.
