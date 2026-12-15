# usb_shield.ps1 - BadUSB keystroke shield + USB device monitor (no admin needed)
#
# - Records every device present at start (baseline).
# - Watches every device-interface arrival/removal (RegisterDeviceNotification).
# - A low-level keyboard hook BLOCKS and LOGS all keystrokes while a new USB
#   device is settling (15 s after last arrival).
# - If the new device exposes a KEYBOARD interface, keystrokes stay blocked until
#   that keyboard is unplugged (max 5 min) and a warning popup appears.
# - New mouse / network adapter / serial port interfaces raise a warning popup.
# Ctrl+Alt+Del always works. Stop: kill the process or create the .stop file.

param(
  [string]$LogDir = 'D:\bsides\evidence\shield',
  [int]$MaxMinutes = 240
)

New-Item -ItemType Directory -Force -Path $LogDir | Out-Null
$baseline = @(Get-PnpDevice | ForEach-Object { $_.InstanceId.ToUpperInvariant() })
$baseline | Set-Content -Encoding utf8 (Join-Path $LogDir 'baseline_devices.txt')

$code = @'
using System;
using System.IO;
using System.Text;
using System.Threading;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Windows.Forms;

public class UsbShield : NativeWindow {
  const int WH_KEYBOARD_LL = 13;
  const int WM_DEVICECHANGE = 0x0219;
  const int DBT_DEVICEARRIVAL = 0x8000;
  const int DBT_DEVICEREMOVECOMPLETE = 0x8004;
  const int DBT_DEVTYP_VOLUME = 2;
  const int DBT_DEVTYP_DEVICEINTERFACE = 5;

  static readonly Guid G_KEYBOARD = new Guid("884b96c3-56ef-11d1-bc8c-00a0c91405dd");
  static readonly Guid G_MOUSE    = new Guid("378de44c-56ef-11d1-bc8c-00a0c91405dd");
  static readonly Guid G_HID      = new Guid("4d1e55b2-f16f-11cf-88cb-001111000030");
  static readonly Guid G_NET      = new Guid("cac88484-7515-4c03-82e6-71a87abac361");
  static readonly Guid G_NDISLAN  = new Guid("ad498944-762f-11d0-8dcb-00c04fc3358c");
  static readonly Guid G_COMPORT  = new Guid("86e0d1e0-8089-11d0-9ce4-08003e301f73");
  static readonly Guid G_DISK     = new Guid("53f56307-b6bf-11d0-94f2-00a0c91efb8b");
  static readonly Guid G_CDROM    = new Guid("53f56308-b6bf-11d0-94f2-00a0c91efb8b");
  static readonly Guid G_VOLUME   = new Guid("53f5630d-b6bf-11d0-94f2-00a0c91efb8b");
  static readonly Guid G_USBDEV   = new Guid("a5dcbf10-6530-11d2-901f-00c04fb951ed");

  [StructLayout(LayoutKind.Sequential)]
  struct KBDLLHOOKSTRUCT { public uint vkCode; public uint scanCode; public uint flags; public uint time; public IntPtr dwExtraInfo; }
  [StructLayout(LayoutKind.Sequential)]
  struct DEV_BROADCAST_DEVICEINTERFACE_HDR { public int dbcc_size; public int dbcc_devicetype; public int dbcc_reserved; public Guid dbcc_classguid; public short dbcc_name; }

  delegate IntPtr LowLevelProc(int nCode, IntPtr wParam, IntPtr lParam);
  [DllImport("user32.dll", SetLastError=true)] static extern IntPtr SetWindowsHookEx(int idHook, LowLevelProc lpfn, IntPtr hMod, uint tid);
  [DllImport("user32.dll")] static extern bool UnhookWindowsHookEx(IntPtr h);
  [DllImport("user32.dll")] static extern IntPtr CallNextHookEx(IntPtr h, int n, IntPtr w, IntPtr l);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern IntPtr GetModuleHandle(string n);
  [DllImport("user32.dll", SetLastError=true)] static extern IntPtr RegisterDeviceNotification(IntPtr h, IntPtr filter, int flags);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int MessageBox(IntPtr h, string t, string c, uint type);
  [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] static extern void keybd_event(byte vk, byte scan, uint flags, UIntPtr extra);

  static UsbShield inst;
  static LowLevelProc procRef;
  static IntPtr hook = IntPtr.Zero;
  static HashSet<string> baseline;
  static string logPath, stopPath;
  static object logLock = new object();
  static List<string> pending = new List<string>();

  static volatile bool blocking = false;
  static long blockUntilTicks = 0;
  static long startTicks;
  static int maxMinutes;
  static bool selfTest = true, selfTestOk = false;
  static int keysThisEpisode = 0, keysTotal = 0;
  static HashSet<string> newKeyboards = new HashSet<string>();
  static List<string> episodeDevices = new List<string>();
  static List<string> episodeWarnings = new List<string>();

  static string J(string s) {
    if (s == null) return "null";
    var sb = new StringBuilder("\"");
    foreach (char c in s) {
      if (c == '"' || c == '\\') { sb.Append('\\'); sb.Append(c); }
      else if (c < 32) sb.Append("\\u" + ((int)c).ToString("x4"));
      else sb.Append(c);
    }
    return sb.Append("\"").ToString();
  }
  static string Now() { return DateTime.Now.ToString("yyyy-MM-ddTHH:mm:ss.fff"); }
  static void Log(string evt, string extraJson) {
    string line = "{\"t\":" + J(Now()) + ",\"event\":" + J(evt) + (string.IsNullOrEmpty(extraJson) ? "" : "," + extraJson) + "}";
    lock (logLock) { pending.Add(line); }
  }
  static void Flush() {
    List<string> copy;
    lock (logLock) { if (pending.Count == 0) return; copy = new List<string>(pending); pending.Clear(); }
    File.AppendAllLines(logPath, copy, new UTF8Encoding(false));
    foreach (var l in copy) Console.WriteLine(l);
  }
  static void Popup(string text, string caption, uint icon) {
    var th = new Thread(() => MessageBox(IntPtr.Zero, text, caption, 0x00040000u | 0x00010000u | 0x00001000u | icon));
    th.IsBackground = true; th.Start();
  }
  static void BlockFor(double seconds) {
    long until = DateTime.UtcNow.AddSeconds(seconds).Ticks;
    if (Interlocked.Read(ref blockUntilTicks) < until) Interlocked.Exchange(ref blockUntilTicks, until);
    if (!blocking) {
      blocking = true; keysThisEpisode = 0; episodeDevices.Clear(); episodeWarnings.Clear();
      Log("BLOCK_START", "\"seconds\":" + seconds);
    }
  }

  static IntPtr HookProc(int nCode, IntPtr wParam, IntPtr lParam) {
    if (nCode >= 0 && selfTest) {
      // self-test only swallows its own injected F24; the user's keys pass through
      var st = (KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(KBDLLHOOKSTRUCT));
      if ((st.flags & 0x10) != 0 && st.vkCode == 0x87) { selfTestOk = true; return (IntPtr)1; }
      return CallNextHookEx(hook, nCode, wParam, lParam);
    }
    if (nCode >= 0 && DateTime.UtcNow.Ticks < Interlocked.Read(ref blockUntilTicks)) {
      var k = (KBDLLHOOKSTRUCT)Marshal.PtrToStructure(lParam, typeof(KBDLLHOOKSTRUCT));
      bool injected = (k.flags & 0x10) != 0;
      int msg = wParam.ToInt32();
      bool up = (msg == 0x101 || msg == 0x105);
      keysThisEpisode++; keysTotal++;
      Log("KEY_BLOCKED", "\"vk\":" + k.vkCode + ",\"scan\":" + k.scanCode + ",\"up\":" + (up ? "true" : "false") +
          ",\"injected\":" + (injected ? "true" : "false") + ",\"flags\":" + k.flags + ",\"hwnd\":" + GetForegroundWindow().ToInt64());
      // only a NEW keyboard keeps the shield up; the user's own typing never extends it
      return (IntPtr)1;
    }
    return CallNextHookEx(hook, nCode, wParam, lParam);
  }

  static string InstanceFromInterface(string name) {
    string s = name;
    if (s.StartsWith(@"\\?\")) s = s.Substring(4);
    int g = s.IndexOf("#{");
    if (g >= 0) s = s.Substring(0, g);
    return s.Replace('#', '\\').ToUpperInvariant();
  }
  static string ClassName(Guid g) {
    if (g == G_KEYBOARD) return "KEYBOARD"; if (g == G_MOUSE) return "MOUSE"; if (g == G_HID) return "HID";
    if (g == G_NET || g == G_NDISLAN) return "NETWORK"; if (g == G_COMPORT) return "SERIAL_PORT";
    if (g == G_DISK) return "DISK"; if (g == G_CDROM) return "CDROM"; if (g == G_VOLUME) return "VOLUME";
    if (g == G_USBDEV) return "USB_DEVICE"; return "OTHER";
  }
  static bool Relevant(string inst) {
    return inst.StartsWith("USB\\") || inst.StartsWith("HID\\") || inst.StartsWith("USBSTOR\\") || inst.StartsWith("SCSI\\") ||
           inst.StartsWith("STORAGE\\") || inst.StartsWith("SWD\\WPDBUSENUM") || inst.StartsWith("UASPSTOR\\");
  }

  protected override void WndProc(ref Message m) {
    if (m.Msg == WM_DEVICECHANGE && m.LParam != IntPtr.Zero) {
      int ev = m.WParam.ToInt32();
      if (ev == DBT_DEVICEARRIVAL || ev == DBT_DEVICEREMOVECOMPLETE) {
        int type = Marshal.ReadInt32(m.LParam, 4);
        bool arrival = ev == DBT_DEVICEARRIVAL;
        if (type == DBT_DEVTYP_DEVICEINTERFACE) {
          byte[] gb = new byte[16]; Marshal.Copy(new IntPtr(m.LParam.ToInt64() + 12), gb, 0, 16);
          Guid cls = new Guid(gb);
          string name = Marshal.PtrToStringUni(new IntPtr(m.LParam.ToInt64() + 28));
          string inst = InstanceFromInterface(name);
          string cn = ClassName(cls);
          bool isNew = !baseline.Contains(inst);
          Log(arrival ? "IFACE_ARRIVAL" : "IFACE_REMOVAL", "\"class\":" + J(cn) + ",\"guid\":" + J(cls.ToString()) + ",\"instance\":" + J(inst) + ",\"new\":" + (isNew ? "true" : "false") + ",\"iface\":" + J(name));
          if (arrival && isNew && Relevant(inst)) {
            if (!episodeDevices.Contains(cn + " " + inst)) episodeDevices.Add(cn + " " + inst);
            BlockFor(15);
            if (cn == "KEYBOARD") {
              newKeyboards.Add(inst);
              BlockFor(300);
              episodeWarnings.Add("KEYBOARD " + inst);
              Log("ALERT_NEW_KEYBOARD", "\"instance\":" + J(inst));
              Popup("A NEW KEYBOARD just appeared:\n\n" + inst + "\n\nThis is how BadUSB attacks work. All keystrokes are being BLOCKED and recorded.\n\nUNPLUG THE USB NOW.\n\nYour keyboard comes back automatically once it is removed (or after 5 minutes). Ctrl+Alt+Del always works.",
                    "USB Shield - POSSIBLE BadUSB", 0x10);
            } else if (cn == "MOUSE" || cn == "NETWORK" || cn == "SERIAL_PORT" || cn == "CDROM") {
              episodeWarnings.Add(cn + " " + inst);
              Log("ALERT_NEW_" + cn, "\"instance\":" + J(inst));
              Popup("The USB also registered as a " + cn + ":\n\n" + inst + "\n\n" +
                    (cn == "MOUSE" ? "Mouse input from it cannot be blocked. Unplug if the pointer moves on its own." :
                     cn == "NETWORK" ? "USB network adapters can hijack traffic (PoisonTap / Bash Bunny style). Consider unplugging." :
                     cn == "SERIAL_PORT" ? "A serial port often means a microcontroller (Arduino/Pico/Flipper)." :
                     "A virtual CD-ROM is unusual for a plain flash drive."),
                    "USB Shield - warning", 0x30);
            }
          } else if (!arrival && newKeyboards.Contains(inst)) {
            newKeyboards.Remove(inst);
            Log("NEW_KEYBOARD_REMOVED", "\"instance\":" + J(inst));
            if (newKeyboards.Count == 0) Interlocked.Exchange(ref blockUntilTicks, DateTime.UtcNow.AddSeconds(3).Ticks);
          }
        } else if (type == DBT_DEVTYP_VOLUME) {
          int mask = Marshal.ReadInt32(m.LParam, 12);
          string letters = "";
          for (int i = 0; i < 26; i++) if ((mask & (1 << i)) != 0) letters += (char)('A' + i);
          Log(arrival ? "VOLUME_MOUNTED" : "VOLUME_REMOVED", "\"letters\":" + J(letters));
        }
      }
    }
    base.WndProc(ref m);
  }

  static void Tick() {
    long now = DateTime.UtcNow.Ticks;
    if (selfTest && now > startTicks + TimeSpan.FromSeconds(2).Ticks) {
      selfTest = false;
      Log(selfTestOk ? "SELFTEST_OK" : "SELFTEST_FAILED", "\"note\":" + J(selfTestOk ? "keyboard hook intercepts input" : "hook did not see test key"));
      Log("ARMED", "\"baseline_devices\":" + baseline.Count);
    }
    if (blocking && now >= Interlocked.Read(ref blockUntilTicks)) {
      blocking = false;
      Log("BLOCK_END", "\"keys_blocked\":" + keysThisEpisode + ",\"new_keyboards_present\":" + newKeyboards.Count);
      if (!selfTestPhase) {
        string devs = episodeDevices.Count == 0 ? "(none)" : string.Join("\n", episodeDevices.ToArray());
        if (episodeWarnings.Count == 0 && keysThisEpisode == 0)
          Popup("USB check finished. No keyboard, mouse, network or serial interface appeared, and nothing tried to type.\n\nYour keyboard is enabled again.\n\nNew interfaces seen:\n" + devs, "USB Shield - looks clean", 0x40);
        else
          Popup("Shield released.\n\nKeystrokes blocked this round: " + keysThisEpisode + "\nWarnings:\n" + string.Join("\n", episodeWarnings.ToArray()) + "\n\nKeep the USB unplugged until it has been analysed.", "USB Shield - BLOCKED ACTIVITY", 0x30);
      }
    }
    if (File.Exists(stopPath) || now > startTicks + TimeSpan.FromMinutes(maxMinutes).Ticks) {
      Log("SHIELD_STOP", "\"keys_total\":" + keysTotal); Flush();
      UnhookWindowsHookEx(hook); Application.ExitThread(); return;
    }
    Flush();
  }
  static bool selfTestPhase = true;

  public static void Run(string[] baselineIds, string logFile, string stopFile, int maxMin) {
    baseline = new HashSet<string>(baselineIds);
    logPath = logFile; stopPath = stopFile; maxMinutes = maxMin;
    startTicks = DateTime.UtcNow.Ticks;
    inst = new UsbShield();
    inst.CreateHandle(new CreateParams());

    int size = Marshal.SizeOf(typeof(DEV_BROADCAST_DEVICEINTERFACE_HDR));
    IntPtr buf = Marshal.AllocHGlobal(size);
    var f = new DEV_BROADCAST_DEVICEINTERFACE_HDR(); f.dbcc_size = size; f.dbcc_devicetype = DBT_DEVTYP_DEVICEINTERFACE;
    Marshal.StructureToPtr(f, buf, false);
    IntPtr reg = RegisterDeviceNotification(inst.Handle, buf, 0x4 /*ALL_INTERFACE_CLASSES*/);
    Log("DEVNOTIFY_REGISTERED", "\"ok\":" + (reg != IntPtr.Zero ? "true" : "false"));

    procRef = HookProc;
    hook = SetWindowsHookEx(WH_KEYBOARD_LL, procRef, GetModuleHandle(null), 0);
    Log("HOOK_INSTALLED", "\"ok\":" + (hook != IntPtr.Zero ? "true" : "false") + ",\"err\":" + Marshal.GetLastWin32Error());

    // self-test: inject harmless F24, confirm the hook sees and swallows it
    var t = new Thread(() => { Thread.Sleep(300); keybd_event(0x87, 0, 0, UIntPtr.Zero); keybd_event(0x87, 0, 2, UIntPtr.Zero); });
    t.IsBackground = true; t.Start();

    var timer = new System.Windows.Forms.Timer(); timer.Interval = 250;
    timer.Tick += (s, e) => { Tick(); if (!selfTest) selfTestPhase = false; };
    timer.Start();
    Application.Run();
  }
}
'@

Add-Type -TypeDefinition $code -ReferencedAssemblies System.Windows.Forms
$log  = Join-Path $LogDir 'shield_log.jsonl'
$stop = Join-Path $LogDir 'shield.stop'
Remove-Item $stop -ErrorAction SilentlyContinue
"shield pid $PID starting, log: $log"
[UsbShield]::Run([string[]]$baseline, $log, $stop, $MaxMinutes)
