# Quarantine gate: recovery

The gate only affects devices that are **new to Windows** after it was turned on.
Everything that was connected when you enabled it keeps working, including the same
device plugged back into the same port. A laptop's built-in keyboard and touchpad are
never affected.

## 1. Normal way out

- In notsobadUSB, switch **Quarantine gate** off (Windows asks for admin), or
- from an administrator terminal:

```powershell
& "C:\Program Files\notsobadUSB\notsobadusb.exe" --gate disable
```

This removes exactly the policy notsobadUSB wrote, restores any device-install policy
you had before, and removes the service.

## 2. A new keyboard or mouse does not work

That is the gate working: it is waiting for approval. Use a device that was connected
when the gate was enabled (or the laptop keyboard), open notsobadUSB, select the held
device and choose how to allow it. If you have no working input at all, try the USB
port the keyboard used before (a device keeps its approval on the same port).

## 3. Without notsobadUSB, from any administrator account

```powershell
reg delete "HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions" /f
schtasks /run /tn "\Microsoft\Windows\Plug and Play\Device Install Group Policy"
gpupdate /target:computer /force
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

3. Close the prompt and continue to Windows.

(If your Windows is not on `C:` in WinRE, use `dir D:\Windows` etc. to find it.)

## Logs

`%ProgramData%\notsobadUSB\gate.log` records every enable, disable, approval and
revocation.
