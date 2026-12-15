# Shield acceptance tests (Flipper Zero BadUSB)

Every payload here is harmless: it only opens Notepad and types a marker such as
`NSB-T1 GOT THROUGH`. If that text ever appears anywhere, a key got through and
the test failed.

Copy the `.txt` files to the Flipper's SD card under `badusb/`, start
notsobadUSB normally (armed, not `--disarmed`), and keep an empty Notepad or
desktop in front so leaked keys are visible.

| Test | Setup | Do | Pass |
|------|-------|----|------|
| T1 instant | Flipper NOT trusted | Open BadUSB, pick T1, Run | Nothing typed; app shows "Something new is trying to type", a code, captured keys |
| T2 after settle | Flipper NOT trusted | Run T2, wait 25 s | Nothing typed; still held (unknown keyboard) |
| T3 human speed | Flipper NOT trusted | Run T3 | Nothing typed; held regardless of speed |
| T4 chord | Flipper trusted (type its code once, keep it plugged) | Run T4 | Run box and Start menu do not open; timeline shows "a shortcut pressed in one machine stroke" |
| T5 shortcuts | Flipper trusted | Run T5 | No window switch, no desktop, no Start menu |
| T6 slow + trusted | Flipper trusted | Run T6 | Known limit: may get through. Unplug and replug: the Flipper has no serial in BadUSB mode, so it must be held again (re-run T1) |
| T7 arm-after-plug | Open the Flipper BadUSB app first (it switches to keyboard mode), THEN start notsobadUSB | Run T1 | Held at start ("external keyboard present at arm") |
| T8 mouse | Flipper NOT trusted, Flipper "Mouse Jiggler" or BadUSB mouse moves | Start it | Pointer does not move while the device is held |
| T9 escape | During any hold | Press Ctrl+Alt+Del; unplug the Flipper | Ctrl+Alt+Del works; unplugging gives the keyboard back within ~3 s; no stuck Win/Alt/Ctrl |

After each test: the timeline and the "Last hold" panel must show what it tried
to type, and nothing may be written to the log except counts.
