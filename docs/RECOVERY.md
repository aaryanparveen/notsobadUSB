# Quarantine gate: recovery

The gate only affects devices that were **not connected** when it was turned on.
Everything connected at that moment keeps working (a device with a serial number on any
port, one without on the port it was in). USB devices Windows merely remembered are
forgotten at that moment, so they ask for approval when plugged in again. A laptop's
built-in keyboard and touchpad are never affected.

Nothing of notsobadUSB is installed while the gate is off: the helper in
`C:\Program Files\notsobadUSB`, its service and its log exist only while the gate is on.

## 1. Normal way out

- In notsobadUSB, switch **Quarantine gate** off (Windows asks for admin), or
- from an administrator terminal:

```powershell
& "C:\Program Files\notsobadUSB\notsobadusb.exe" --gate disable
```

This removes exactly the policy notsobadUSB wrote, restores any device-install policy
you had before (checked against the backup), and removes the service, the helper folder,
its log and `HKLM\SOFTWARE\notsobadUSB`.

## 2. A new keyboard or mouse does not work

That is the gate working: it is waiting for approval. Use a device that was connected
when the gate was enabled (or the laptop keyboard), open notsobadUSB, select the held
device and choose how to allow it. If you have no working input at all, plug in a
keyboard that was connected when you turned the gate on, into the port it was in.

## 3. Without notsobadUSB, from any administrator account

```powershell
reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions" /f
schtasks /run /tn "\Microsoft\Windows\Plug and Play\Device Install Group Policy"
gpupdate /target:computer /force
sc.exe stop notsobadUSB
sc.exe delete notsobadUSB
rd /s /q "C:\Program Files\notsobadUSB"
reg delete "HKLM\SOFTWARE\notsobadUSB" /f
```

Then unplug and replug the device. If it still has no driver, open Device Manager,
uninstall the device and scan for hardware changes.

## 4. No working input at all (Windows Recovery Environment)

WinRE has its own registry, so USB keyboards work there.

1. On the sign-in screen hold **Shift** and choose **Power > Restart**, then
   **Troubleshoot > Advanced options > Command Prompt**. (If Device Encryption /
   BitLocker is on you will need the recovery key from your Microsoft account.)
2. Run:

```bat
reg load HKLM\X C:\Windows\System32\config\SOFTWARE
reg delete HKLM\X\Policies\Microsoft\Windows\DeviceInstall\Restrictions /f
reg unload HKLM\X
```

3. Close the prompt and continue to Windows. The notsobadUSB service notices the gate
   is off and unregisters itself; remove its folder with step 3 above.

(If your Windows is not on `C:` in WinRE, use `dir D:\Windows` etc. to find it.)

## Logs

While the gate is on, `C:\Program Files\notsobadUSB\gate.log` records every enable,
approval, revocation, boot self-test and policy-integrity change. It is deleted with the
helper when the gate is turned off (results are then shown in a dialog instead).
