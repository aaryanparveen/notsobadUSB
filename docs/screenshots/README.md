# Screenshots

The top-level README shows the three images below. This file lists what each one must
show so that anyone can capture or re-capture them and get the same result.

## For all three

- Build with `cargo build --release` and start the exe from Explorer, not from an IDE or
  agent terminal. Some packaged (MSIX) apps redirect `%LOCALAPPDATA%` for programs they
  start, so a copy launched from inside them reads different settings and trusted devices.
- Display scaling at 100 %, window at its default size (1280 x 800). Do not resize it.
- Capture the window only (Alt + Print Screen, or a crop of a full-screen capture) and save
  it as PNG under the exact file name below. Keep each file under about 500 KB.
- Check every image for personal data before committing it. The inspector shows serial
  numbers, instance IDs, MAC and IP addresses, volume labels and file paths with your user
  name. Use test devices, or crop or blur anything that identifies you or your machine.
- No real passwords on screen. Keys typed during a hold are shown in plain text, your own
  included.

## overview.png: main window and device inspector

Must show:

- The shield armed (mint state) with the self-test line passed.
- The device list with at least one device under "New since armed" and some under
  "Baseline", and the protection layers with Keyboard Shield on.
- One device selected in the inspector, Overview tab, with its verdict and the weighted
  reasons. A USB flash drive or a gaming mouse with macro keys reads well: both have
  several interfaces and a non-trivial verdict.
- The bottom timeline with a few real events (device connected, hold started, hold ended).

How: start notsobadUSB normally, plug in the device, wait until its 15 s hold has ended,
then select it.

## held.png: Keyboard Shield holding a Flipper Zero

Must show:

- The takeover for a new keyboard: the "possible BadUSB attack" view, the 6-digit unlock
  code, the countdown to the Windows lock, and the captured keys decoded on screen (for
  test T1: `WIN+R`, `notepad`, `ENTER`, `NSB-T1 GOT THROUGH`).
- The held device named in the takeover (a Flipper in BadUSB mode reports `046D:C529` by
  default).
- Behind it, if visible, an empty Notepad or desktop: nothing got through.

How: follow [`tests/badusb/README.md`](../../tests/badusb/README.md), test T1 with the
Flipper not trusted. While a keyboard is held, every key and the mouse are blocked, so
Print Screen and Snipping Tool cannot be used. Start a delayed capture first, then run the
payload within 20 seconds:

```powershell
# Waits 20 s, then saves the primary screen (physical pixels) to the desktop as held.png.
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
Add-Type -Namespace W -Name Dpi -MemberDefinition '[DllImport("user32.dll")] public static extern bool SetProcessDPIAware();'
[W.Dpi]::SetProcessDPIAware() | Out-Null
Start-Sleep -Seconds 20
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$bmp = New-Object System.Drawing.Bitmap $b.Width, $b.Height
[System.Drawing.Graphics]::FromImage($bmp).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$bmp.Save("$HOME\Desktop\held.png", [System.Drawing.Imaging.ImageFormat]::Png)
```

Crop the result to the notsobadUSB window afterwards. Unplug the Flipper to end the hold
(do not type the code, or the Flipper becomes trusted until it is unplugged).

## gate-card.png: Quarantine Gate approval card

Must show:

- The Quarantine Gate layer on ("new devices wait").
- A newly plugged-in device selected in the inspector with the approval card above the
  tabs: "Waiting for your OK · no driver loaded", the verdict, the functions read from its
  descriptors, VID:PID and vendor, the names the device gives itself marked unverified, and
  the approval buttons (for a flash drive: "Allow storage, read-only", "Allow everything
  once", "Allow always" if it has a unique serial, "Keep blocked").
- No click on any approval button yet.

How: turn on the Quarantine Gate from the protection layers (Windows asks for admin unless
the app already runs as administrator; wait for the self-test and answer "Yes" in the
keep-or-revert dialog), then plug in a USB flash
drive that was not connected when the gate was turned on and select it. Afterwards choose
"Keep blocked" and turn the gate off again if you do not want to keep it. If anything goes
wrong, see [`docs/RECOVERY.md`](../RECOVERY.md).
