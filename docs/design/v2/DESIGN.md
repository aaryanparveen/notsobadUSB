# notsobadUSB · Design spec v2 "PLUG"

Replaces v1 "THRESHOLD" (../DESIGN.md). Product behaviour is unchanged; everything visual, structural and verbal is new.
Reference: `mockup.html` (open with `?frame=A|B|C|D|E|L`) and the PNGs next to this file:

| File | Shows |
|---|---|
| `frame-a-home.png` | Home, armed, 4 devices (new flash drive, network adapter worth a glance, trusted G502, receiver already here), row hover |
| `frame-b-g502-trust.png` | Device summary for the G502 HERO: kind explanation, "can it…", weighted reasons, how trust works, toast with Undo |
| `frame-c-details.png` | Device Details tab for the VendorC flash drive: section index, identity (claims vs facts), what Windows made + driver stacks, descriptor tree, storage, collapsed sections |
| `frame-d-locked.png` | LOCKED takeover: Digispark-like 16D0:0753 typing `powershell -w hidden …`, 6-digit code with typed progress, 3:00 countdown |
| `frame-e-protection.png` | Protection & settings: four layers with honest status, hold/lock, typing rules, app, trusted devices, self-test |
| `logo-sheet.png` | Mascot states at 32 px and 16 px, light/dark taskbar, wordmark |

---

## 1. Concept

**It takes one to know one.** The mark is a little USB plug with tiny horns and a halo: a reformed BadUSB that now works for you. It is the logo, the tray icon and the status light at once. Its face *is* the state: calm (armed, all fine), watching (holding keys / something worth a glance), alarmed (locked / danger), asleep (protection off). Its body takes the state colour; the window takes the plug's mood.

The rest of the interface steps back:

1. **Answer first, details one click deeper.** Every screen opens with a sentence a non-expert can act on ("You're protected.", "It's fine, and it's yours.", "Something new is trying to type."). All technical data still exists, in a Details tab of grouped, collapsible sections.
2. **One accent per state.** Neutral warm-charcoal UI, paper-white text, and exactly one state colour on screen at a time (mint / honey / tomato / pebble). Toggles and primary buttons are paper, not coloured, so colour always means state.
3. **Shape + word + colour, never colour alone.** Verdicts use a circle (fine), diamond (worth a glance), rounded square (danger), ring (already here); the mascot changes expression; every state has a word.
4. **Rows, not cards.** Lists are borderless rows separated by whitespace; containers appear only where something is explained (the trust panel) or floats (toast).
5. **Dither is the signature, used lightly.** Ordered (Bayer 4×4) dither appears in three places only: the mascot's body shading, the soft edge where the state band dissolves into the page (plus the mascot's floor glow), and timed things (countdown bar dissolve, state-change wipe). Never behind text.
6. **Friendly, honest copy.** Plain words, second person, short sentences, no jargon in default views, no fake reassurance. "Coming soon · needs admin" is said out loud.

Not: purple, gradients, glass, blur, glow, card grids, emoji, eyebrow labels, section numbers, monospace as costume (mono is only for IDs, bytes, keys and times).

---

## 2. Information architecture

Three places in the title bar, one pushed page, one takeover, one tray.

| Place | Default view (answers) | One click deeper |
|---|---|---|
| **Home** | Am I safe? (state band: mascot, sentence, master switch, self-test line). What's plugged in, is it OK? (device rows: name, plain kind, capability chips, verdict). What just happened? (Lately: last 4 events; Last hold: decoded keys + cadence) | Device page (Summary / Details), Activity, Trusted devices |
| **Device page** (pushed from a row; back = "← Plugged in", Esc, mouse back button) | **Summary tab**: verdict sentence + kind explanation, "What it can do" chips + "Can't …" line, "Why we think so" weighted reasons + score, trust panel (status, how trust works, fingerprint, Stop trusting / Trust), its story (per-device timeline), actions (Trust / Allow once / Stop trusting) | **Details tab**: every technical section, collapsible, with a sticky section index |
| **Activity** | Timeline of events (grouped by day, filter chips: All / Holds / Locks / Devices / Settings), Keystroke capture of the current or last hold (decoded text with keycaps, cadence strip, rule verdicts, "kept in memory only", Clear) | Each event expands inline to its evidence (device, rule, timings); "Open device" link; Log folder |
| **Protection** | Four layers with honest status + switch; Holding and locking; Typing rules; App; Trusted devices; Self-test | Layer "Learn more" expanders; "Turn on the rest…" (admin) sheet |
| **Takeover** (LOCKED) | Full-screen on every monitor: what happened, unplug instruction, code to type, countdown, what it tried to type | none (no navigation while locked) |
| **Tray** | Mascot icon in state colour/expression; tooltip "notsobadUSB · Armed · 4 devices" | Menu: Open · Pause protection 15 min / Resume · Last hold… · Protection… · Quit |

### 2.1 Where every data item lives

| Data | Default | One click deeper |
|---|---|---|
| Global state (OFF / ARMED / HOLDING / LOCKED) | State band on Home; title-bar mascot everywhere; state word in title bar off Home; tray | Activity |
| Hold countdown (15 s) | Home band turns honey: "Holding your keys for 12 s"; dissolve bar under the sentence | Activity live capture |
| Verdict clean / caution / danger | Row verdict (shape + word); device page verdict sentence | Reasons with weights + score on Summary |
| Weighted reasons | Summary "Why we think so" (sign, sentence, evidence in mono, weight) | Raw rule IDs in Details › Verdict log |
| Capabilities: type / click / network / serial / storage / CD-ROM | Row chips (only the ones it *can*), Summary big chips + one "Can't …" line | Interfaces section shows which interface grants each |
| Vendor (VID table) | Row name; Summary sub-line | Details › Identity "Maker" with "ID 346D has no registered name" |
| Manufacturer / product strings | Row name uses them | Details › Identity as **claims**: `"VendorC"` + tag `it says` |
| VID:PID, serial, USB version, speed, port | Summary header meta (port), fingerprint line | Details › Identity |
| Descriptor tree (config → interface → endpoints), HID report descriptor bytes | – | Details › Descriptors (tree) + "Report descriptor" sub-block (hex, 16 bytes/row, decoded usage pages beside) |
| Interfaces Windows created + driver stack per node | – | Details › What Windows made (tree; stack `usbhub3 → USBSTOR`), Details › Drivers (versions, INF, signer) |
| Storage: SCSI identity, capacity, partitions, volumes | Row sub-line "Flash drive · E:" | Details › Storage (metadata only, files never opened) |
| Network adapter: MAC, IP, gateway | Row chip "network" | Details › Network (MAC, IPv4/IPv6, gateway, DNS, link speed); shows "none" when absent |
| COM ports | Row chip "serial" | Details › COM ports; "none" when absent |
| All PnP properties (hundreds) | – | Details › All properties: filter field, grouped by DEVPKEY category, name / value rows, copy per row |
| Raw hex | – | Details › Raw bytes: every descriptor, offset column, 16 bytes per row |
| Timeline of events | Home › Lately (4) | Activity (all, filterable), Device › Its story (per device) |
| Keystroke capture (decoded text, keycaps, cadence) | Home › Last hold | Activity › capture panel; takeover shows live capture |
| Self-test status | Home band meta line; Protection footer | Protection › Self-test (Run again, per-check results) |
| Settings: hold seconds, cap, typing rules R1–R3, lock-on-rule, start with Windows, close to tray, sounds | – | Protection |
| Trusted devices list | Row verdict "Trusted by you" | Protection › Trusted devices; Device › trust panel |
| Protection layers (Shield, Gate, Sandbox, Storage hardening) | Band meta "Keyboard Shield on" | Protection › layers |
| Copy report / Export JSON | – | Details index footer |

### 2.2 Navigation rules
- Title-bar nav: **Home · Activity · Protection** (segmented pills). Ctrl+1/2/3. The current state word + mark appear at the right of the title bar on every page except Home (Home already shows the band).
- Device page is a push, not a tab: back arrow, Esc, Alt+←, mouse button 4. Summary / Details is a segmented control (Ctrl+Tab toggles). The app remembers the last tab per session; it always opens on Summary for a device that is new, held or danger.
- Details sections: click header or index entry; index click scrolls and expands. "Expand all / Collapse all" in the index header context menu. Expansion state persists per section name across devices.
- A notification (toast or takeover) that names a device has "Open" / "Show keys" which deep-links.

---

## 3. Layout (1280 × 800, 100 % DPI; all values DIP)

Grid: outer margin 64 left/right (48 at width < 1180). Main column + aside with a 64 gutter. Baseline unit 4, layout unit 8.

### 3.1 Title bar (all pages): 0–48
- Mark: 16×16 bitmap at 2× = 32×32 at (16, 8).
- Wordmark: Nib face at 2 px/pixel, 14 tall, at (58, 17). `notsobad` paper, `USB` state colour.
- Nav: starts x 232, y 8; pills 32 tall, radius 10, padding 0 14, gap 4; Segoe UI Semibold 13.5. Active: `raised2` fill + paper text; inactive: muted text, hover `raised` fill.
- State word (off Home): right-aligned ending at x 1126, verdict mark 16 + Semibold 13 in the state colour.
- Window buttons: 3 × 46×48 at the right edge; 10×10 glyphs, 1 DIP muted strokes; hover `raised2`, close hover `#C42B1C` with white glyph.
- The whole bar except controls is a drag region. No bottom border; the band below gives separation.

### 3.2 Home (frame A)
| Region | Rect (x, y, w, h) | Notes |
|---|---|---|
| State band | 0, 48, 1280, 184 | Fill `{state}-soft`. Bottom edge: 24-tall Bayer fade (2 DIP cells) from soft → ground at y 232–256 |
| Mascot | 64, 72, 128, 128 | 32×32 at 4×, soft pixels |
| Floor glow | 56, 198, 144, 20 | Elliptical Bayer glow in state colour, peak 40 % |
| Headline | 232, 84 | Display 30/38 |
| Sub | 232, 130, w 640 | Body-L 15/23 muted, 2 lines max |
| Meta line | 232, 194 | Small 13/18 faint, items gap 18, first has a check |
| Master switch | right 64, y 110 | Label Semibold 15 + caption 13 muted, right-aligned; toggle-L 52×30 in state colour |
| "Plugged in" header | 64, 272, w 768 | H2 17/24 + count faint; right link "Trusted devices ›" |
| Device rows | 64, 308, w 768 | Row 72 tall, gap 2; hover fill extends 12 beyond on both sides |
| Hidden built-ins line | 64, after rows + 18 | Small faint, "Show" link |
| Aside "Lately" | 896, 272, w 320 | 4 events, then "All activity →" |
| Aside "Last hold" | 896, ~590, w 320 | Meta line, decoded keys (mono 13.5/28 + keycaps), cadence strip 320×18, footer small faint |

### 3.3 Device page, Summary (frame B)
| Region | Rect | Notes |
|---|---|---|
| Back link | 64, 64 | "← Plugged in", Semibold 13 muted |
| Header | 64, 100, w 1152, h 64 | Tile-L 64×64 (glyph 3×) · name Title 26/32 · sub 14/22 muted · segmented Summary/Details at right |
| Main column | 64, 204, w 664 | Verdict line (mark 22 + H 21/28), paragraph 15/24 muted max 620, "What it can do" (H3 + big chips 32 tall), "Can't …" line, "Why we think so" grid, score row with "All the technical details →" |
| Aside | 792, 204, w 424 | Trust panel (`raised`, radius 20, padding 24), then "Its story" |
| Toast | right 24, bottom 24, w 400 | See 6.10 |

Reasons grid columns: sign 28 · sentence 1fr · evidence auto (mono 12 faint) · weight 44 right-aligned (mono, + in honey, − in mint). Row 34 tall. Score row: top hairline, 12 padding.

### 3.4 Device page, Details (frame C)
| Region | Rect | Notes |
|---|---|---|
| Header | as 3.3, sub-line shows the verdict mark + word inline | |
| Section index | 64, 204, w 196 | Entries 34 tall, radius 10; active `raised` fill + paper; counts right in faint; "none" entries in faint; hairline; Copy report / Export JSON |
| Content | 300 … 1216 (916) | Two columns of 432 with a 52 gap when width ≥ 1180; one column below |
| Section | | Header 32 tall: chevron 16 · H3 15/22 · right hint small faint; body below with 6 gap; 28 between sections |
| Collapsed section | full content width, 44 tall | Top hairline, chevron-right, name 170 wide, one-line summary faint, optional trailing control (e.g. Filter field 180×28) |

Section order (index order): Identity · What Windows made · Descriptors (incl. HID report descriptors) · Drivers · Storage · Network · COM ports · All properties · Raw bytes. Sections that don't apply say "none" and are not expandable.

### 3.5 Takeover, LOCKED (frame D)
Full-monitor borderless always-on-top viewport per monitor; primary monitor gets the content, others get ground + mascot + one sentence.
| Region | Rect | Notes |
|---|---|---|
| Ground | full | `alarm-ground` #160E0E |
| Top edge | 0, 0, w, 3 solid alarm; then 24 tall Bayer fade (#B8463C, 32 % → 0) | The only dither on this screen besides mascot + bar |
| Mascot | 96, 96, 128, 128 | `alarmed`, floor glow in alarm |
| Headline | 96, 268, w 560 | 34/42 Semibold, −0.3 tracking |
| Instruction | below +12 | 16/25, `#D8C9C4`, unplug sentence bolded paper |
| Device row | +28 | Tile 44 (`#2A1817`) chip glyph in `#FF9A8F`, name, ids, verdict mark "Danger" |
| Capture | +28 | Caption row; box `#211413` radius 12, mono 14/22, keycap for chords, block cursor alarm; comparison strip 560×16 (alarm ticks = what it typed, ghost ticks `#3A2523` = how a person would have typed it); caption with rule name |
| Code column | 760, 268, w 424 | Prompt Semibold 15; code in Nib 7 px soft pixels (35×49 per digit, space between triplets); slot bars 35×4 radius 2 under each digit (typed alarm, next paper, rest `#3A2523`); helper small |
| Countdown | below hairline (+32) | Bahnschrift 44/48 "2:52" + "until Windows locks"; dissolve bar 424×8 radius 4; helper small |
| Footer | 0, 728, 1280, 72 | Top hairline `#2E1B1A`; "Ctrl + Alt + Del always works." · "Clicking can't unlock this: a BadUSB can be a mouse too." · Mute alarm button right |

### 3.6 Protection (frame E)
| Region | Rect | Notes |
|---|---|---|
| Page title | 64, 80 | Title 26/32 + one-line muted explanation |
| Layers | 64, 160, w 560 | Rows ≥ 72, padding 16 0, hairlines between; tile 44 · name Semibold 15 + status pill · description 13/19 muted (max 420) · toggle 40×22 at right, top-aligned +12 |
| Trusted devices | 64, after layers + 28 | H3 + count + "Add from plugged-in ›"; rows 44: tile 32, name, fingerprint mono 12 faint, "Remove" ghost |
| Settings | 688, 160, w 528 | Groups: Holding and locking · Typing rules · App. Row ≥ 52 (≥ 44 single-line), hairline between, label Semibold 14/20 + help 12.5/18 muted, control right |
| Self-test line | 64, bottom 24 | Mark + result sentence + "Run again" |

### 3.7 Activity (no frame; build from these specs)
Left 64…792: day groups (H3 "Today", "Yesterday", "Dec 12"), event rows 52 tall (time mono 12 faint 52 wide · event sentence 14 · evidence 12.5 muted · optional mark). Filter pills above (All · Holds · Locks · Devices · Settings). Right 856…1216: "Keys from the last hold" panel: meta, decoded text (mono 15/30, keycaps), cadence strip 360×24 with a human-zone band (80–250 ms gaps) and rule markers, verdict line ("Typed like a person" / "R1 · faster than a person"), footer "Kept in memory only · Clear now".

### 3.8 Resizing and DPI
- Min 1024×680: aside drops below the main column on Home and Device pages under 1180 wide; Details content goes to one column; Protection stacks Settings below Layers. Band height stays 184; mascot shrinks to 3× (96) under 760 tall.
- All bitmaps scale by integer factors of device pixels: `u = round(scale × ppp)`. At 150 % the 4× mascot becomes 6 physical px per art pixel.

---

## 4. Colour

### 4.1 Neutrals
| Token | Hex | Use |
|---|---|---|
| `ground` | `#131316` | Window background |
| `raised` | `#1A1A1E` | Row hover, panels, index active, segmented track |
| `raised2` | `#222227` | Chips, tiles, secondary buttons, active nav pill, steppers |
| `raised3` | `#2B2B31` | Toggle off track, pressed, keycaps, active segment |
| `line` | `#25252B` | Hairlines (1 DIP) |
| `paper` | `#F2EFE7` | Primary text, toggle-on track, primary button |
| `muted` | `#A8A59D` | Secondary text (7.4:1 on ground) |
| `faint` | `#85837C` | Tertiary text, times, hints (4.9:1 on ground, 4.5:1 on raised; never on raised2) |
| `ink` | `#0D0D10` | Text/glyphs on paper or state fills, mascot outline |
| toast fill | `#202025` | Toast only |

### 4.2 State colours (one per state; all ≥ 8:1 on ground)
| State | Ink | Soft (band / pill fill) | Shade (mascot `:` and horns) | Mark | Mascot |
|---|---|---|---|---|---|
| calm: ARMED, clean, trusted | `#8BE0A8` | `#172019` | `#5DB884` | circle + check | calm (wink on first run / about) |
| watch: HOLDING, caution, partly on | `#F2C14E` | `#221D11` | `#C9952A` | diamond + ! | watching |
| alarm: LOCKED, danger | `#FF6F61` | `#241212` (takeover ground `#160E0E`) | `#D2483C` | rounded square + × | alarmed |
| sleep: OFF | `#8F8E97` | `#1B1B1F` | `#6B6A73` | ring + dot | asleep |
| known (neutral verdict: already here) | `#85837C` | – | – | ring + dot | – |

Precedence for the window/tray state: LOCKED > HOLDING > ARMED > OFF. Device verdicts don't change the band colour; they change only the sentence ("…one is worth a glance") and their own row.

Takeover text tints (on `#160E0E`): body `#D8C9C4`, secondary `#B9A9A4`, surfaces `#211413` / `#2A1817`, hairline `#2E1B1A`, ghost ticks `#3A2523`, typed-digit dim `#7C6764`.

Mascot metals: metal `#C9CCD3`, metal shade `#8E929C` (asleep: `#A9ACB4` / `#7A7D86`), halo `#FFF3CF` (asleep `#C9C7C0`; light taskbar `#3A3A40`), glint `#FFFFFF`.

### 4.3 Rules
- One state colour visible at a time, plus at most one other only where it carries meaning (a honey "Partly on" pill, a honey reason weight).
- Toggles ON = paper track + ink knob (the master switch alone uses the state colour). Primary buttons = paper. Danger primary = alarm fill + ink text (takeover only).
- Focus ring: 2 DIP paper outline, 2 DIP offset, radius = component radius + 2.
- Selection: paper background, ground text. Text caret paper.
- Light theme is out of scope for v2; all tokens are named so a light set can be added (`ground #F6F4EE`, `paper #17171A`, state inks darkened to ≥ 4.5:1).

---

## 5. Typography

Faces (from `C:\Windows\Fonts`): `segoeui.ttf` (Regular), `seguisb.ttf` (Semibold), `segoeuil.ttf` (Light, unused by default), `bahnschrift.ttf` (default instance = Regular), `CascadiaMono.ttf` (fallback `consola.ttf`). Display voice for the brand = the custom **Nib** 5×7 pixel face (Appendix A.3), used only for the wordmark and the unlock code.

| Token | Family | Size / line | Weight | Tracking | Use |
|---|---|---|---|---|---|
| display | Segoe UI | 30 / 38 | Semibold | −0.2 | State sentence on Home |
| alarm-display | Segoe UI | 34 / 42 | Semibold | −0.3 | Takeover headline |
| title | Segoe UI | 26 / 32 | Semibold | 0 | Device name, page title |
| verdict | Segoe UI | 21 / 28 | Semibold | 0 | Summary verdict line |
| h2 | Segoe UI | 17 / 24 | Semibold | 0 | Home section headers |
| h3 | Segoe UI | 15 / 22 | Semibold | 0 | Sections, groups, layer names |
| body-l | Segoe UI | 15 / 23–24 | Regular | 0 | Band sub, explanations |
| body | Segoe UI | 14 / 22 | Regular | 0 | Default |
| label | Segoe UI | 13.5 / 20 | Semibold | 0 | Buttons, nav, chips-big, verdict words |
| small | Segoe UI | 13 / 18 | Regular | 0 | Row sub-lines, meta, help |
| chip | Segoe UI | 12.5 / 16 | Semibold | 0 | Chips |
| keycap | Segoe UI | 11 / 18 | Semibold | +0.3 | Keycaps only (uppercase) |
| mono | Cascadia Mono | 13 / 20 (12.5 in KV, 12 for evidence/time) | Regular | 0 | IDs, hex, paths, times, keys |
| capture | Cascadia Mono | 14 / 22 (takeover), 13.5 / 28 (Home) | Regular | 0 | Decoded keystrokes |
| number | Bahnschrift | 44 / 48 (countdown), 14 / 32 (steppers) | Regular | 0 | Countdown, stepper values |
| pixel | Nib | 2 px (title bar), 6 px (about), 7 px soft (code) | – | 1 px advance | Wordmark, code digits |

Rules: max line length 75 ch for paragraphs (620 DIP at body-l). Sentence case everywhere. No all-caps except keycaps. Numbers in tables tabular (Cascadia is monospaced; Segoe UI numerals are tabular by default).

---

## 6. Spacing, shape, components

Spacing scale: 2, 4, 8, 12, 16, 20, 24, 28, 32, 48, 64. Rule of thumb: 8 inside a group, 24–28 between groups, 64 page margins. More space above a heading than below (28 / 8).

Radii: 6 keycaps / claim tags · 8 small buttons, inputs · 10 buttons, nav pills, index entries · 12 tiles-44, chips (full), capture box · 14 rows (hover) · 16 toast · 18 tiles-64 · 20 panels · full pills/toggles.

### 6.1 Device row (72 tall)
`[tile 44] 16 [name 15 Semibold / sub 13 muted, flex, ellipsis] 16 [chips, 150] 16 [verdict, 132] 16 [chevron 16]`
- Tile: `raised2`, radius 12, glyph 12×12 at 2× in `#C9C6BE`, soft pixels.
- Sub-line copy pattern: `{plain kind} · {where/drive} · {when / how}` e.g. "Flash drive · E: · new, plugged in 2 min ago".
- Chips list only what it **can** do, max 2 + "+1".
- States: default (no fill) · hover (`raised` radius 14, extends 12 left/right) · pressed (`raised2`) · focused (focus ring) · held (verdict slot shows "Holding · 12 s" with a 3 px dissolve underline in honey) · removed (row at 50 % for 60 s, sub "unplugged 13:20", then moves to Activity).
- Click anywhere opens the device page; Enter too.

### 6.2 Verdict mark + word
16×16 mark, 8 gap, label 13.5 Semibold in the state ink. Words: **Looks fine** · **Trusted by you** · **Worth a glance** · **Danger** · **Already here** (baseline) · **Checking…** (during hold; honey diamond outline, no fill).
Marks (vector, egui painter): circle r 7.5 fill + check polyline (4.6,8.2)(7,10.6)(11.4,5.6) 1.8 ink; diamond (8,.6)(15.4,8)(8,15.4)(.6,8) + bar + dot; rounded square r 3.5 + ×; ring r 6.6 1.6 stroke + dot r 2.

### 6.3 "Can it…" capability chips
- Row chip: 24 tall, radius 12, `raised2`, padding 7 left / 10 right, glyph 12 (1×) + 6 + chip text. Labels: types · clicks · network · serial · stores files · acts like a CD.
- Big chip (Summary): 32 tall, radius 16, padding 10/14, glyph + label 13.5 Semibold + optional muted qualifier ("Type *with its macro keys*").
- The things it can't do are one faint sentence below, never greyed-out chips.
- A capability that is the reason for a caution/danger verdict gets the state-coloured glyph (only that glyph).

### 6.4 Weighted reasons
Grid (sign · sentence · evidence · weight). Sign `+` (raises risk, honey or alarm) / `−` (lowers risk, mint) in mono Semibold. Sentence body 14. Evidence mono 12 faint (`HID 03/01/01`, `046D:C08B`, `4 ms ±0.4`). Weight mono right. Footer: "Risk score **N of 100** · {low|medium|high}{, and you trust it}" + link to Details.

### 6.5 Collapsible section
Header 32: chevron (down when open, right when closed; rotates 90° in 120 ms), H3, right-aligned hint (small faint). Collapsed form inside lists: 44 tall with top hairline and a one-line summary. Whole header is the hit target; Space/Enter toggles; Ctrl+click toggles all.

### 6.6 Key / value list
Two columns: key 132 (13 muted) · value (mono 12.5 paper, followed by an optional sans note in faint). Rows 30 (5 + 20 + 5). Claims (strings the device reports about itself) render as `"VendorC"` + tag `it says` (11 Semibold muted on `raised2`, radius 6). Facts derived by the app (vendor table, serial match) are plain. Hover a row: `raised` fill and a copy button at the right; double-click copies the value.

### 6.7 Trees (descriptors, what Windows made)
Mono 12.5 / 24. Node label in muted, values paper, connectors (`├ └`) and helpers faint. Indent 3 ch per level. Driver stacks render inline `usbhub3 → USBSTOR`, last (function) driver in paper. Each node expands to its own KV block on click.

### 6.8 Toggles, steppers, inputs, segmented
- Toggle: 40×22, radius 11, knob 16; off `raised3` / knob muted; on `paper` / knob ink; disabled `raised2` / knob `raised3`. Toggle-L (master) 52×30, knob 22, on = state colour.
- Stepper: 32 tall, radius 10, `raised2`; − and + cells 30 wide; value Bahnschrift 14, min-width 56. Hold seconds 5–60 step 5; cap 1:00–10:00 step 0:30.
- Text input / filter: 28–32 tall, radius 8, `raised`, search glyph, placeholder faint, focus ring.
- Segmented: track `raised` radius 12 padding 3; segment 30 tall radius 9, label 13 Semibold; active `raised3` + paper.

### 6.9 Buttons
| Kind | Fill | Text | Use |
|---|---|---|---|
| primary | paper | ink | One per view max (Trust this device, Allow once) |
| secondary | raised2 | paper | Stop trusting, Undo, Turn on the rest… |
| ghost | none (hover raised) | muted | Remove, Why trust at all? |
| danger | alarm | ink | Takeover only (none by default; Mute alarm is secondary) |
Sizes: 36 tall (radius 10, padding 16, label 13.5) and sm 30 (radius 8, padding 12, label 13). Press: content offset 1 DIP down + fill one step lighter (egui can't scale; see §9). Disabled: 40 % opacity, no hover.

### 6.10 Toast
400 wide, auto height (min 56), radius 16, fill `#202025`, inner top highlight 1 DIP `#FFFFFF0D`, bottom-right 24 from the window edge (or the work area when the window is hidden). Mark 16 · title 14 Semibold + body 13 muted · one action (secondary sm). Auto-dismiss 6 s (paused on hover); errors persist. Max 3 stacked, 8 gap, newest at the bottom.

### 6.11 Panels
Only for explanations that belong together (trust panel, admin sheet). `raised`, radius 20, padding 24, no border, no shadow.

### 6.12 Takeover code entry
- Code: 6 digits in two groups of 3, Nib face at 7 px soft pixels (digit 35×49), 14 px between digits, 35 between groups.
- Typing is consumed by the hook; no focus needed; there is no text field and no mouse interaction with the code.
- Progress: typed digits dim to `#7C6764`, their slot bars turn alarm; next digit's slot bar is paper (blinks 1 Hz while the window is visible); remaining slots `#3A2523`.
- Wrong code: the six slots flash alarm twice (2 × 120 ms), text "That's not it. 2 tries left." After the 3rd wrong try: digits dissolve out and the new code dissolves in (Bayer, 240 ms), text "Here's a fresh code."
- Backspace removes the last typed digit; Esc clears all typed digits.
- Countdown: Bahnschrift 44, updates once per second; dissolve bar = remaining fraction drawn as coverage, edge 6 cells wide.

### 6.13 Settings row, layer row
See 3.6. Layer status pills (24 tall, radius 12, label 12 Semibold): **On** (calm soft/ink) · **Partly on** (watch soft/ink) · **Off** (raised2/muted) · **Coming soon · needs admin** (raised2/muted; toggle disabled; row name muted; tile `raised` with faint glyph).

### 6.14 Tray
Icon = 16×16 mark in the current state (1× for 16, 2× nearest for 32; Windows asks for 16/20/24/32: draw 16 at 1×, 20/24 by centring the 16 bitmap with 2/4 px transparent margin, 32 at 2×). HOLDING shows `watching`; LOCKED shows `alarmed`; OFF shows `asleep`. Tooltip: "notsobadUSB · Armed · 4 devices". Left click opens the window; menu as §2.

---

## 7. Motion

Idle = no animation, no repaint. Everything below runs only while its trigger is live.

| Moment | What moves | Duration / easing | Frequency budget |
|---|---|---|---|
| State change (ARMED ↔ HOLDING ↔ OFF) | Band soft colour wipes from the mascot outward as a Bayer dissolve (16 steps); mascot swaps expression on step 8; headline cross-fades | 240 ms, ease-out `(0.23,1,0.32,1)`, ~30 fps | Few per day |
| Mascot blink | Eyes replaced by closed-eye rows for 120 ms | every 4–7 s random, only while the window is focused and ARMED; stops after 2 min idle | Cheap: one repaint per blink |
| Mascot watching | The two eye rects shift 1 art px back toward centre and out again every 900 ms (draw-time offset, no extra bitmap) | only while HOLDING | 15 s windows |
| Hold countdown | Dissolve underline under the band sentence; number ticks once per second | per second | 15 s windows |
| LOCKED takeover in | Viewport appears at full opacity (no fade: alarms must be instant); top fade band then Bayer-sweeps in once | 200 ms | Rare |
| Code digit typed | Slot bar fills (no bounce) | 80 ms | Per key |
| Wrong code | Slots flash alarm ×2 | 2 × 120 ms | Rare |
| Row hover | Fill appears | 80 ms ease | Often: keep tiny |
| Section expand | Chevron rotates; content height animates; content fades in | 160 ms ease-out | Occasional |
| Page push (device page) | Content slides 12 DIP from right + fades | 180 ms ease-out; back is 140 ms | Occasional |
| Toast in / out | Slides up 12 DIP + fades in / fades out | 200 ms in, 140 ms out | Occasional |
| Trust confirmed | Mascot does one wink (wink frame 400 ms) | once | Rare = earned delight |
| Everything clean after a hold | Mascot goes watching → calm with a 1-art-px hop (up 1, down 1) | 2 × 80 ms | Rare |

Never animate: keyboard-initiated navigation (Ctrl+1/2/3, Tab focus), nav pill changes, list scrolling, hex/props tables. Reduced motion (Windows "Animation effects" off, `SPI_GETCLIENTAREAANIMATION`): replace slides with 100 ms fades, no blink/hop, dissolves become instant cuts.

---

## 8. Copy

Voice: a calm friend who knows USB. Second person, plain verbs, short sentences, no exclamation marks. Say what happened, what it means, what to do. Never "threat detected", "malicious", "exploit", "suspicious activity" in default views (they may appear in Details evidence). Never blame the user.

| Where | String |
|---|---|
| Home ARMED, all fine | **You're protected.** 4 devices plugged in, all look fine. Anything new waits 15 seconds before it can type. |
| Home ARMED, one caution | **You're protected.** 4 devices plugged in. Three look fine, one is worth a glance. |
| Home HOLDING | **Holding your keys for 12 s.** Something new was plugged in: VendorC ProductCode. Keep typing if you like; we'll deliver nothing until we've had a look. |
| Hold ended clean (toast) | **Flash drive looks fine.** It only stores files. 26 keys you typed during the hold were kept back. [Show keys] |
| Home OFF | **Protection is off.** Devices are listed but nothing is held. [Turn on] |
| Row sub-lines | Flash drive · E: · new, plugged in 2 min ago · Gaming mouse with programmable keys · Keyboard and mouse receiver · here before you armed |
| **G502 (first time, held)** | **This is a mouse with programmable keys.** Its extra buttons show up to Windows as a small keyboard, so it can type. That's normal for gaming mice. If it's yours, trust it and it won't be held again. [Trust this device] [Allow once] |
| G502 (trusted) | **It's fine, and it's yours.** This is a mouse with programmable keys. Those extra buttons show up to Windows as a small keyboard, so it can type. That's normal for gaming mice, and it's why it was held for 15 seconds the first time you plugged it in. |
| Trust panel | Trusted devices skip the hold. · Plugging it in won't pause your keyboard any more. · We know it by its fingerprint, not its name. A lookalike that copies the name won't match. · The typing rules still watch it. If it ever types faster than a person, Windows locks. |
| Trust toast | **G502 HERO is trusted.** It'll skip the hold from now on. [Undo] |
| Fingerprint changed | **This looks like your G502, but it isn't the same.** Its layout changed since you trusted it, so it's being treated as new. |
| Caution (network adapter) | **Worth a glance.** This adds a network connection. That's normal for a USB Ethernet adapter, but a BadUSB can use one to redirect your traffic. [Allow once] [Trust] |
| Capabilities | It can: type · click · use the network · open a serial port · store files · act like a CD. "Can't use the network, open a serial port, store files or act like a CD." |
| Rules (plain + ID) | Faster than a person (R1) · Machine-regular rhythm (R2) · Released faster than a finger (R3) |
| Takeover | **Something new is trying to type.** Every key is on hold. **Unplug the device you just connected** and your keyboard comes right back. · If it's your new keyboard, type this code · 2 of 6 typed. Just type, no need to click first. Three wrong tries and you get a fresh code. · 2:52 until Windows locks · If it's still plugged in at 3:00, Windows locks. Sign back in and this screen comes back with a new code. · Ctrl + Alt + Del always works. · Clicking can't unlock this: a BadUSB can be a mouse too. |
| Takeover, after unplug (toast) | **Unplugged. Your keyboard is back.** It tried to type 47 keys; none got through. [See what it typed] |
| Wrong code | That's not it. 2 tries left. / Here's a fresh code. |
| Trusted keyboard trips a rule | **Windows was locked.** Your Keychron K2 typed faster than a person (R1). If that was a macro, you can turn this rule off for it. |
| Layers | Keyboard Shield · On · Holds every key for 15 s when anything new is plugged in. Locks the keyboard if a new keyboard appears. / Quarantine Gate · Coming soon · needs admin · New devices get no drivers at all until you say yes. Not built yet. / Sandbox Reader · Coming soon · needs admin · Look inside a USB stick from a sealed virtual machine, never mounted by Windows. Not built yet. / Storage hardening · Partly on · AutoPlay is off for you. Blocking AutoRun and running programs from USB sticks needs admin. |
| Capture privacy | Kept in memory only. Cleared when you quit. |
| Self-test | Self-test passed 2 min ago: hook answers in 0.04 ms, device watcher alive, log writable. / Self-test failed: the keyboard hook didn't answer. Protection may not work. [Run again] [Open log] |
| Empty Home | Nothing plugged in. That's very relaxing. |

---

## 9. egui implementation notes (egui 0.32, eframe + glow)

**Window.** `ViewportBuilder::default().with_title("notsobadUSB").with_decorations(false).with_inner_size([1280.,800.]).with_min_inner_size([1024.,680.]).with_icon(mark_icon(calm, 32))`. Title bar: drag region → `ViewportCommand::StartDrag`; double-click → `Maximized(!m)`; close → hide to tray when "Close to the tray" is on (`CancelClose` + `Visible(false)`). 6-DIP edge zones → `BeginResize(dir)`.

**Fonts.** Load bytes with `std::fs::read` from `C:\Windows\Fonts`: `segoeui.ttf`→"ui", `seguisb.ttf`→"ui-sb", `bahnschrift.ttf`→"num", `CascadiaMono.ttf` (fallback `consola.ttf`)→"mono", `seguisym.ttf`→"sym" fallback. Families: `Proportional=[ui, sym]`, `Name("sb")=[ui-sb, ui, sym]`, `Name("num")=[num, ui]`, `Monospace=[mono, sym]`. Semibold is a separate family, not a weight. Use `LayoutJob` + `TextFormat { font_id, color, line_height: Some(lh), extra_letter_spacing }` for the tracked display sizes (negative `extra_letter_spacing` is fine). Single-line labels: `wrap.max_rows = 1`, `overflow_character = Some('…')`.

**Style.** `Visuals::dark()` then override: `panel_fill = window_fill = ground`, `extreme_bg_color = raised`, `selection.bg_fill = paper`, `selection.stroke = ground`, `text_cursor.stroke = paper 1.5`, widget rounding per §6. Set `Spacing::item_spacing = (8, 8)`, `button_padding = (16, 0)`, interact size 36. Scrollbars: `ScrollStyle::floating()` width 4, handle `raised3`, hover `muted`.

**Pixel art (mascot, glyphs, Nib).** Build meshes, not per-pixel shapes, and cache them per `(bitmap, state, scale, ppp)`:
```rust
let ppp = ctx.pixels_per_point();
let u = (scale * ppp).round().max(1.0);            // physical px per art pixel
let o = (origin * ppp).round();                    // snap origin to device px
for (y,row) in rows.iter().enumerate() { for (x,ch) in row.bytes().enumerate() {
    let Some(c) = color_of(ch, x, y) else { continue };   // ':' → if (x+y)&1==1 {shade} else {body}
    let r = Rect::from_min_size(pos2(o.x + x as f32*u, o.y + y as f32*u), vec2(u,u)) / ppp;
    mesh.add_colored_rect(r, c);
}}
```
"Soft pixels" (scale ≥ 3 only): an exterior corner of a lit pixel whose two orthogonal neighbours on that corner are both empty gets radius `0.5·u`. Draw those pixels with `RectShape::filled(r, CornerRadius { nw, ne, sw, se }, c)` (u8 per corner, in points); all others go in the mesh. Interior pixels are never rounded, so there are no holes. 16×16 tray / title-bar and 2× sizes: no rounding.

**Dither.** Upload once: `BAYER4` 4×4 masks for k = 0..16 (lit = white α255) with `TextureOptions { magnification: Nearest, minification: Nearest, wrap_mode: Repeat, .. }`. Uses:
- Band edge fade: 24 DIP tall strip = 12 rows of 2-DIP cells; draw 12 thin quads, row j with mask `k = round(16·(1 − (j+.5)/12))`, tinted `{state}-soft`, UVs in cell units anchored to window origin (so the pattern never swims).
- Floor glow: precompute a 72×10-cell RGBA texture per state (alpha from the elliptical coverage threshold), Nearest, drawn at 144×20.
- Countdown / hold bar: two quads (solid part + 6-cell edge as 6 one-cell-wide quads with decreasing k) clipped to a rounded rect (draw the track, then the fill with `painter.with_clip_rect`; round the ends by drawing the first/last 4 DIP as circles).
- State-change wipe: for 240 ms draw the band as `k = clamp(16·t − d)` per 8-DIP column where `d` = distance from the mascot in columns / 6; 16 quads max per frame. When t = 1 draw a plain fill.

**Vector glyphs.** Chevron/check/back/search/copy/speaker as `PathShape::line(points, Stroke::new(1.6, color))` on a 16×16 box; caps look fine at this size. Verdict marks: `circle_filled`, `convex_polygon` (diamond), `rect_filled` with radius 3.5, plus their inner strokes 1.8 ink.

**Rows and lists.** `ScrollArea::vertical().show_rows(ui, 72., n, …)` for long lists (Activity, properties: row 30). Hover/press fills via `ui.interact(rect, id, Sense::click())`; draw the fill before the content. Button press: since egui has no transforms on arbitrary widgets, offset content by +1 DIP y and use the next-lighter fill while `is_pointer_button_down_on()`.

**Animation & idle CPU.** Use `ctx.animate_bool_with_time_and_easing(id, open, 0.16, easing::cubic_out)` for expanders, toasts, page push. Blink: store `next_blink_at` and call `ctx.request_repaint_after(next_blink_at − now)` only while focused + ARMED + < 2 min since last input. Countdown: `request_repaint_after` to the next second boundary. Never call `request_repaint()` unconditionally. Backend threads (hook, device watcher) push into a channel and call `ctx.request_repaint()`; coalesce keystrokes to ≤ 30 repaints/s during a hold. Hidden window: build only takeover/toast viewports.

**Takeover.** One `show_viewport_immediate` per monitor, `with_decorations(false).with_always_on_top().with_taskbar(false).with_position(monitor_origin).with_inner_size(monitor_size)`, opaque `alarm-ground` clear colour (no transparency needed in v2). Send `Focus` + `RequestUserAttention(Critical)`. The code is read hook-side; the viewport itself never needs keyboard focus and has no clickable unlock. Only "Mute alarm" is clickable.

**Tray.** `tray-icon` + `muda`. Generate RGBA icons at startup from the 16×16 bitmaps (Appendix A.1) for the 5 states × {dark, light} (light = halo `#3A3A40`); choose by `HKCU\Software\Microsoft\Windows\CurrentVersion\Themes\Personalize\SystemUsesLightTheme`. Swap the icon only on state change.

**Accessibility.** Every custom widget sets `response.widget_info(|| WidgetInfo::labeled(...))`; verdict marks expose their word; the takeover headline and instruction are the first AccessKit nodes. All text ≥ 4.5:1 (faint never on raised2/raised3). Full keyboard: Tab order follows reading order; Enter opens rows; Space toggles; Esc goes back / closes sheets.

---

## 10. Mascot & logo

- **Mark**: USB plug, body up, connector down, two holes in the metal shell; dark-shade horns at the top corners hooking outward; a floating halo. Expressions carry the state; colour reinforces it.
- **Wordmark**: Nib pixel face, `notsobad` + `USB`, 1-pixel advance, one extra pixel before `USB`. `notsobad` is paper; `USB` takes the current state colour (mint by default). Sizes: 2 px/pixel in the title bar (14 tall), 3 px in about/tray menu header, 6 px soft-pixel for splash/about. Clear space = 1 mascot width on all sides of the lock-up; never stretch, outline, or recolour `notsobad`.
- **Lock-up**: mascot (32×32 at 5×) left, 28 gap, wordmark (6 px) baseline-aligned to the mascot's eye line, tagline "It takes one to know one." in body-l muted.
- **States**: calm (smile, eyes forward), watching (eyes slid toward the port, flat mouth), alarmed (wide eyes, open mouth, halo knocked crooked), asleep (closed eyes, no halo, z z), wink (brand, first run, after trusting).

---

## Appendix A · Bitmaps (copy into code; identical to `mockup.html`)

### A.1 Mark, 16×16 (tray 16 px = 1×; title bar = 2×; 48 px icon = 3×)

Legend: `.` clear · `#` ink `#0D0D10` · `+` body (state colour) · `h` horn (state shade) · `=` metal `#C9CCD3` · `*` halo `#FFF3CF` (on a light taskbar draw `*` as `#3A3A40`).

```
calm              watching          alarmed           
................  ................  ........****....  
.....******.....  .....******.....  ....****........  
..h..........h..  ..h..........h..  ..h..........h..  
..hh........hh..  ..hh........hh..  ..hh........hh..  
..############..  ..############..  ..############..  
..#++++++++++#..  ..#++++++++++#..  ..#++++++++++#..  
..#++#++++#++#..  ..#+++#++++#+#..  ..#++##++##++#..  
..#++#++++#++#..  ..#+++#++++#+#..  ..#++##++##++#..  
..#++++++++++#..  ..#++++++++++#..  ..#++++++++++#..  
..#+++#++#+++#..  ..#++++++++++#..  ..#++++##++++#..  
..#++++##++++#..  ..#++++###+++#..  ..#++++##++++#..  
..#++++++++++#..  ..#++++++++++#..  ..#++++++++++#..  
...##########...  ...##########...  ...##########...  
....#=#==#=#....  ....#=#==#=#....  ....#=#==#=#....  
....#======#....  ....#======#....  ....#======#....  
....########....  ....########....  ....########....  
```
```
asleep            wink              
................  ................  
................  .....******.....  
..h..........h..  ..h..........h..  
..hh........hh..  ..hh........hh..  
..############..  ..############..  
..#++++++++++#..  ..#++++++++++#..  
..#++++++++++#..  ..#+++++++#++#..  
..#++##++##++#..  ..#++##+++#++#..  
..#++++++++++#..  ..#++++++++++#..  
..#++++++++++#..  ..#+++#++#+++#..  
..#++++##++++#..  ..#++++##++++#..  
..#++++++++++#..  ..#++++++++++#..  
...##########...  ...##########...  
....#=#==#=#....  ....#=#==#=#....  
....#======#....  ....#======#....  
....########....  ....########....  
```

### A.2 Mascot, 32×32 (hero 4× = 128 px, takeover 4×, about / first run 5–6×)

Legend as A.1 plus `:` body shade, drawn as a one-art-pixel checker (`(x+y)&1 ? shade : body`), the dither signature · `-` metal shade `#8E929C` · `w` eye glint `#FFFFFF`.

`calm`
```
...........**********...........
.........**..........**.........
...........**********...........
.....h....................h.....
.....hh..................hh.....
......hh................hh......
......hhh..............hhh......
.......hhh............hhh.......
.......##################.......
......#++++++++++++++++++#......
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++w#++++++++w#++::#.....
.....#++++##++++++++##++::#.....
.....#++++##++++++++##++::#.....
.....#++++##++++++++##++::#.....
.....#++++++++++++++++++::#.....
.....#+++++++#++++#+++++::#.....
.....#++++++++####++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
......#::::::::::::::::::#......
.......##################.......
.........#===========-#.........
.........#===========-#.........
.........#==##====##=-#.........
.........#==##====##=-#.........
.........#===========-#.........
.........#===========-#.........
.........#------------#.........
.........##############.........
```
`watching`
```
...........**********...........
.........**..........**.........
...........**********...........
.....h....................h.....
.....hh..................hh.....
......hh................hh......
......hhh..............hhh......
.......hhh............hhh.......
.......##################.......
......#++++++++++++++++++#......
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++w#++++++++w#::#.....
.....#++++++##++++++++##::#.....
.....#++++++##++++++++##::#.....
.....#++++++##++++++++##::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++####++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
......#::::::::::::::::::#......
.......##################.......
.........#===========-#.........
.........#===========-#.........
.........#==##====##=-#.........
.........#==##====##=-#.........
.........#===========-#.........
.........#===========-#.........
.........#------------#.........
.........##############.........
```
`alarmed`
```
...............********.........
............***........**.......
.........*****..................
.....h..*.................h.....
.....hh..................hh.....
......hh................hh......
......hhh..............hhh......
.......hhh............hhh.......
.......##################.......
......#++++++++++++++++++#......
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++##++++++++##++::#.....
.....#+++#w##++++++#w##+::#.....
.....#+++####++++++####+::#.....
.....#++++##++++++++##++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#+++++++++##+++++++::#.....
.....#++++++++####++++++::#.....
.....#++++++++####++++++::#.....
.....#+++++++++##+++++++::#.....
......#::::::::::::::::::#......
.......##################.......
.........#===========-#.........
.........#===========-#.........
.........#==##====##=-#.........
.........#==##====##=-#.........
.........#===========-#.........
.........#===========-#.........
.........#------------#.........
.........##############.........
```
`asleep`
```
............****................
..............*...**............
.............*.....*............
.....h......****...**.....h.....
.....hh..................hh.....
......hh................hh......
......hhh..............hhh......
.......hhh............hhh.......
.......##################.......
......#++++++++++++++++++#......
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#+++#++#++++++#++#+::#.....
.....#+++####++++++####+::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#+++++++++##+++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
......#::::::::::::::::::#......
.......##################.......
.........#===========-#.........
.........#===========-#.........
.........#==##====##=-#.........
.........#==##====##=-#.........
.........#===========-#.........
.........#===========-#.........
.........#------------#.........
.........##############.........
```
`wink`
```
...........**********...........
.........**..........**.........
...........**********...........
.....h....................h.....
.....hh..................hh.....
......hh................hh......
......hhh..............hhh......
.......hhh............hhh.......
.......##################.......
......#++++++++++++++++++#......
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++w#++::#.....
.....#++++++++++++++##++::#.....
.....#+++####+++++++##++::#.....
.....#+++#++#+++++++##++::#.....
.....#++++++++++++++++++::#.....
.....#+++++++#++++#+++++::#.....
.....#++++++++####++++++::#.....
.....#++++++++++++++++++::#.....
.....#++++++++++++++++++::#.....
......#::::::::::::::::::#......
.......##################.......
.........#===========-#.........
.........#===========-#.........
.........#==##====##=-#.........
.........#==##====##=-#.........
.........#===========-#.........
.........#===========-#.........
.........#------------#.........
.........##############.........
```

### A.3 "Nib" 5×7 pixel face (wordmark + unlock-code digits). Advance = glyph width + 1 px; space = 3 + 1.

```
0      1      2      3      4      5      6      
.###.  ..#..  .###.  #####  ...#.  #####  ..##.  
#...#  .##..  #...#  ...#.  ..##.  #....  .#...  
#..##  ..#..  ....#  ..#..  .#.#.  ####.  #....  
#.#.#  ..#..  ...#.  ...#.  #..#.  ....#  ####.  
##..#  ..#..  ..#..  ....#  #####  ....#  #...#  
#...#  ..#..  .#...  #...#  ...#.  #...#  #...#  
.###.  .###.  #####  .###.  ...#.  .###.  .###.  
```
```
7      8      9      n      o      t      s      
#####  .###.  .###.  .....  .....  .#...  .....  
....#  #...#  #...#  .....  .....  .#...  .....  
...#.  #...#  #...#  #.##.  .###.  ####.  .####  
..#..  .###.  .####  ##..#  #...#  .#...  #....  
.#...  #...#  ....#  #...#  #...#  .#...  .###.  
.#...  #...#  ...#.  #...#  #...#  .#..#  ....#  
.#...  .###.  .##..  #...#  .###.  ..##.  ####.  
```
```
b      a      d      U      S      B      
#....  .....  ....#  #...#  .###.  ####.  
#....  .....  ....#  #...#  #...#  #...#  
#.##.  .###.  .##.#  #...#  #....  #...#  
##..#  ....#  #..##  #...#  .###.  ####.  
#...#  .####  #...#  #...#  ....#  #...#  
#...#  #...#  #...#  #...#  #...#  #...#  
####.  .####  .####  .###.  .###.  ####.  
```

### A.4 Device and layer glyphs, 12×12 (`#` = ink; 1× in chips, 2× in 44 px tiles, 3× in 64 px tiles)

```
drive         mouse         keyboard      network       dongle        
....####....  ...#####....  ............  ............  ............  
....#..#....  ..#..#..#...  ............  ...######...  ............  
....####....  .#...#...#..  ............  ...#....#...  ....####....  
...######...  .#..###..#..  ############  ...######...  ....#..#....  
...#....#...  .#...#...#..  #.#.#.#.#.##  .....##.....  ....####....  
...#....#...  .#########..  #..........#  .....##.....  ...######...  
...#.##.#...  .#.......#..  ##.#.#.#.#.#  ############  ...#....#...  
...#....#...  .#.......#..  #..........#  .#........#.  ...#....#...  
...#....#...  .#.......#..  #..######..#  .#.##..##.#.  ...#....#...  
...#....#...  .#.......#..  ############  .#........#.  ....####....  
....####....  ..#.....#...  ............  .##########.  ............  
............  ...#####....  ............  ............  ............  
```
```
chip          shield        sandbox       gate          disk          
............  ............  ............  ............  ............  
...#.#.#.#..  ..########..  ..########..  ..#......#..  ............  
..########..  ..#......#..  ..#......#..  ..#......#..  ############  
..#......#..  ..#......#..  ..#.####.#..  ..########..  #..........#  
###.####.###  ..#..##..#..  ..#.#..#.#..  ..#......#..  #..........#  
..#.#..#.#..  ..#..##..#..  ..#.#..#.#..  ..#......#..  ############  
###.#..#.###  ..#......#..  ..#.####.#..  ..########..  #..........#  
..#.####.#..  ...#....#...  ..#......#..  ..#......#..  #.......##.#  
..#......#..  ....#..#....  ..########..  ..#......#..  #..........#  
..########..  .....##.....  ............  ..#......#..  ############  
...#.#.#.#..  ............  ............  ............  ............  
............  ............  ............  ............  ............  
```
