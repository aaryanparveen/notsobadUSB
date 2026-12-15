# goodUSB: device information APIs (implementation reference)

Goal: show everything about a plugged-in USB device (identity, serial, descriptors, interfaces,
endpoints, strings, driver stack, storage/volume, HID, network, COM) from a **non-admin** process,
starting from a `DBT_DEVICEARRIVAL` interface path such as
`\\?\USB#VID_346D&PID_5678#FC134DFC01243#{a5dcbf10-6530-11d2-901f-00c04fb951ed}`.

- **Target stack:** Rust, `windows-sys`, x86_64. Signatures below are Win32 C prototypes plus
  their `windows-sys` paths. Struct layouts are language-neutral (byte offsets, total sizes).
- **Verification:** every "verified" claim was checked on 2026-12-15 by a throwaway C# probe
  compiled with Roslyn `csc` (`/platform:x64`, .NET Framework 4.8). It ran **non-elevated**
  (Medium integrity) on Windows 11 Home 10.0.26300. Probe source and raw outputs:
  `C:\Users\Aaryan\AppData\Local\Temp\claude\s\837875009687\scratchpad\usbprobe\Probe.cs`
  (outputs `out_usb.txt`, `out_hid.txt`, `out_storage.txt`, `out_net.txt`, `out_errors.txt`,
  `out_hub0.txt`, `out_dump_evidence.txt` in the same folder). The probe is not part of the repo.
- **Sources:** Windows SDK 10.0.19041 headers on this machine (`usbioctl.h`, `usbspec.h`,
  `devpkey.h`, `devpropdef.h`, `cfg.h`, `cfgmgr32.h`, `hidpi.h`, `winioctl.h`), the local
  `windows-sys` 0.59.0 and 0.61.2 crate sources (`~/.cargo/registry`), learn.microsoft.com, and the
  USBView sample (URLs inline and in section 12).

Hardware available for testing: 2 xHCI root hubs, a USB HID keyboard/touchpad combo (ASUS
`0B05:19B6`, full speed), Intel BT (`8087:0033`), a UVC webcam composite (`322E:2122`, high speed),
I2C HID touchpad, an NVMe disk, Bluetooth COM ports, and many network adapters. **Not available:**
a USB flash drive, an external hub, a SuperSpeed device, a USB NIC, or a USB CDC serial device. The
flash drive from the evidence log (`USB\VID_346D&PID_5678\FC134DFC01243`) is still in this
machine's PnP history, and its properties were dumped as a phantom devnode (section 2.6).

---

## 0. Summary: what works non-admin (verified on this machine)

| Operation | Result (non-admin) |
|---|---|
| `CM_Get_Device_ID_List[_Size]W("USB", ENUMERATOR\|PRESENT)` | OK (6 present, 58 total incl. history) |
| `CM_Locate_DevNodeW` NORMAL / PHANTOM | OK. NORMAL on a non-present device fails with `CR_NO_SUCH_DEVNODE` (0x0D). PHANTOM succeeds. |
| `CM_Get_DevNode_Property_Keys` + `CM_Get_DevNode_PropertyW` | OK (71 keys on the webcam, 59 on the phantom evidence drive) |
| `CM_Get_DevNode_Status` | OK. Phantom devnode returns `CR_NO_SUCH_DEVNODE` (0x0D) |
| `CM_Get_Parent/Child/Sibling`, `CM_Get_Device_ID[_Size]` | OK |
| `CM_Get_Device_Interface_List[_Size]W` (hub, HC, HID, disk, volume, COM) | OK |
| `CM_Get_Device_Interface_PropertyW(path, DEVPKEY_Device_InstanceId)` | OK (interface path to instance ID) |
| Disk `DEVPKEY_Device_RemovalRelations` / `CM_Get_Device_ID_List(REMOVALRELATIONS)` | OK: lists the disk's `STORAGE\Volume\...` devnodes |
| `CM_Open_DevNode_Key(KEY_READ)` SOFTWARE key `NetCfgInstanceId`, HARDWARE key `PortName` | OK |
| `CreateFileW` on a **hub** interface with access 0, `GENERIC_READ`, `GENERIC_READ\|WRITE`, `GENERIC_WRITE` | **OK, all four** |
| Every hub IOCTL below through a **0-access** hub handle | **OK** |
| `CreateFileW` on a host-controller interface + `IOCTL_USB_GET_ROOT_HUB_NAME` | OK |
| `IOCTL_USB_GET_NODE_INFORMATION` / `IOCTL_USB_GET_HUB_INFORMATION_EX` | OK (76 / 77 bytes) |
| `IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX` / `_EX_V2` | OK |
| `IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME` | OK. Equals `DEVPKEY_Device_Driver` on 3/3 devices, which confirms Address = port |
| `IOCTL_USB_GET_PORT_CONNECTOR_PROPERTIES` | OK |
| `IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION` config (9 bytes, then `wTotalLength`) | OK on all 3 devices, **even when the device is suspended (D2/D3)** |
| same, BOS (`bcdUSB > 0x0200`) | OK (also while suspended) |
| same, string descriptors (LANGID list, iManufacturer, iProduct) | OK for a device in D0. **`ERROR_GEN_FAILURE` (31)** for devices in D2/D3 (selective suspend) and for a device that has no strings |
| same, **HID report descriptor (type 0x22)** | **OK, 419 bytes**: the raw report descriptor is readable without a driver |
| same, device qualifier (0x06) on a full-speed device | `ERROR_GEN_FAILURE` (31): the device STALLs, as expected |
| Hub IOCTL on an empty port | CONNECTION_INFORMATION_EX OK with `ConnectionStatus=0`. GET_DESCRIPTOR fails with **433** `ERROR_NO_SUCH_DEVICE`. DRIVERKEY_NAME fails with **87** |
| Port 0 or port > NumberOfPorts | **87** `ERROR_INVALID_PARAMETER` |
| Undersized IOCTL buffers | **122** `ERROR_INSUFFICIENT_BUFFER` |
| HID collection `CreateFileW` with access 0, share R\|W | OK (14/14 collections incl. keyboard and mice) |
| HID keyboard/mouse with `GENERIC_READ` | **5** `ERROR_ACCESS_DENIED` (system opens them exclusively) |
| `HidD_GetAttributes`, `HidD_GetPreparsedData`, `HidP_GetCaps`, `HidP_GetButtonCaps/ValueCaps` | OK on a 0-access handle |
| `HidD_Get{Manufacturer,Product,SerialNumber}String` with 4096-byte buffer | **87** on USB HID (hidusb). OK on I2C HID |
| same with a buffer of 4094 bytes or less | OK. Serial fails with **87** when the device has no iSerialNumber |
| Disk interface `CreateFileW(GENERIC_READ)` (fixed NVMe) | **5** `ERROR_ACCESS_DENIED` |
| Disk interface `CreateFileW(0)` + `IOCTL_STORAGE_QUERY_PROPERTY` (device, adapter), `IOCTL_STORAGE_GET_DEVICE_NUMBER`, `IOCTL_STORAGE_GET_HOTPLUG_INFO`, `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX`, `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` | **OK** |
| `IOCTL_DISK_GET_LENGTH_INFO` on a 0-access disk or volume handle | **5** (the IOCTL is `FILE_READ_ACCESS`) |
| Volume `CreateFileW(0)` + `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, `IOCTL_STORAGE_GET_DEVICE_NUMBER` | OK |
| `GetVolumeNameForVolumeMountPointW(volumeInterfacePath + "\")` | OK: gives `\\?\Volume{GUID}\` |
| `GetVolumePathNamesForVolumeNameW`, `QueryDosDeviceW`, `FindFirstVolumeW` | OK |
| `GetVolumeInformationW`, `GetDiskFreeSpaceExW` (fixed volumes only, see the safety notes in 5.6) | OK |
| `GetAdaptersAddresses`, then mapping to a devnode via `NetCfgInstanceId` | OK |
| Rust port (windows-sys 0.61.2, msvc target) of list, then hub/port, then CONNECTION_INFO_EX, then config, then iProduct | OK (same results as C#, section 10.1) |

---

## 1. From the arrival path to a device instance

### 1.1 Interface classes

| Interface class | GUID | windows-sys constant |
|---|---|---|
| USB device (the log's `USB_DEVICE`) | `a5dcbf10-6530-11d2-901f-00c04fb951ed` | `Win32::Devices::Usb::GUID_DEVINTERFACE_USB_DEVICE` |
| USB hub | `f18a0e88-c30c-11d0-8815-00a0c906bed8` | `Win32::Devices::Usb::GUID_DEVINTERFACE_USB_HUB` |
| USB host controller | `3abf6f2d-71c4-462a-8a92-1e6861e6af27` | `Win32::Devices::Usb::GUID_DEVINTERFACE_USB_HOST_CONTROLLER` |
| USB billboard | `5e9adaef-f879-473f-b807-4e5ea77d1b1c` | `Win32::Devices::Usb::GUID_DEVINTERFACE_USB_BILLBOARD` |
| Disk | `53f56307-b6bf-11d0-94f2-00a0c91efb8b` | `Win32::System::Ioctl::GUID_DEVINTERFACE_DISK` |
| Volume | `53f5630d-b6bf-11d0-94f2-00a0c91efb8b` | `Win32::System::Ioctl::GUID_DEVINTERFACE_VOLUME` |
| COM port | `86e0d1e0-8089-11d0-9ce4-08003e301f73` | `Win32::System::Ioctl::GUID_DEVINTERFACE_COMPORT` |
| HID collection | `4d1e55b2-f16f-11cf-88cb-001111000030` | `Win32::Devices::HumanInterfaceDevice::GUID_DEVINTERFACE_HID` |
| Keyboard | `884b96c3-56ef-11d1-bc8c-00a0c91405dd` | `...HumanInterfaceDevice::GUID_DEVINTERFACE_KEYBOARD` |
| Mouse | `378de44c-56ef-11d1-bc8c-00a0c91405dd` | `...HumanInterfaceDevice::GUID_DEVINTERFACE_MOUSE` |
| Network adapter | `cac88484-7515-4c03-82e6-71a87abac361` | `Win32::NetworkManagement::Ndis::GUID_DEVINTERFACE_NET` |
| WPD | `6ac27878-a6fa-4155-ba85-f98f491d4f33` | `Win32::Devices::PortableDevices::GUID_DEVINTERFACE_WPD` |
| WPD-related (seen in the log under `SWD\WPDBUSENUM`) | `10497b1b-ba51-44e5-8318-a65c837b6661`, `f33fdc04-d1ac-4e8e-9a30-19bbd4b108ae` | not in the SDK headers. Treat generically |

The probe originally used the wrong COM GUID (`...-08002be10318`). The value above is the
correct one. It is verified: it lists the two Bluetooth COM ports.

### 1.2 Interface path to instance ID (verified)

Do **not** convert the path string by hand. `#` and `\` escaping, letter case, and the nested
paths inside volume and WPD IDs make that fragile. Ask PnP:

```c
// windows_sys::Win32::Devices::DeviceAndDriverInstallation::CM_Get_Device_Interface_PropertyW
CONFIGRET CM_Get_Device_Interface_PropertyW(LPCWSTR pszDeviceInterface, const DEVPROPKEY *PropertyKey,
    DEVPROPTYPE *PropertyType, PBYTE PropertyBuffer, PULONG PropertyBufferSize /*bytes*/, ULONG ulFlags /*0*/);
// key = DEVPKEY_Device_InstanceId -> DEVPROP_TYPE_STRING, e.g. "HID\VID_0B05&PID_19B6&Col06\6&15ae9f2&0&0005"
```

Then call `CM_Locate_DevNodeW(&dn, instanceId, CM_LOCATE_DEVNODE_NORMAL)`. If the device is already
gone you get `CR_NO_SUCH_DEVNODE` (0x0D). Retry with `CM_LOCATE_DEVNODE_PHANTOM` (1) to still read
its stored properties.

### 1.3 Walking to the physical USB device

| Arrival class | Walk |
|---|---|
| `USB_DEVICE` | This is the USB device, or a composite **function** `USB\VID_x&PID_y&MI_nn\...` (a function also registers the USB_DEVICE interface when its driver uses it). If the instance has `&MI_`, take `CM_Get_Parent` to reach the composite parent. |
| `DISK` (`USBSTOR\DISK&...`, `SCSI\DISK&...` for UASP) | `CM_Get_Parent` gives the USB device (or the `&MI_` function, then its parent). Evidence: `USBSTOR\...\FC134DFC01243&0` has parent `USB\VID_346D&PID_5678\FC134DFC01243`. |
| `VOLUME` (`STORAGE\VOLUME\...`) | The parent is **`ROOT\volmgr\0000`** (verified), not the disk. Map volume to disk with device numbers (5.4), or list the disk's RemovalRelations. |
| `HID` (`HID\VID_..&COLnn\...`) | `CM_Get_Parent` gives the USB interface devnode (`USB\VID..` or `&MI_nn`). Verified: the ASUS `USB\VID_0B05&PID_19B6\5&274d72c6&0&3` has children `HID\...&COL01..COL09`. |
| `WPD` (`SWD\WPDBUSENUM\_??_USBSTOR#...`) | A software devnode. Its instance ID embeds the disk path. Resolve it via the disk. |

A devnode is the **hub child** (the physical USB device) when its parent exposes
`GUID_DEVINTERFACE_USB_HUB`. Check with
`CM_Get_Device_Interface_List(GUID_DEVINTERFACE_USB_HUB, parentInstanceId, PRESENT)`, which returns a
non-empty list for a hub.

### 1.4 Timing from the evidence log (all times UTC, verified from stored properties)

| Time | Event |
|---|---|
| 13:11:17.2525 | `USB\VID_346D...` `DEVPKEY_Device_LastArrivalDate` (devnode created, hub enumeration done) |
| 13:11:17.3088 | `DEVPKEY_Device_FirstInstallDate` (driver install, first time on this PC) |
| 13:11:17.3957 | `USBSTOR\DISK...` LastArrivalDate |
| 13:11:17.397 | shield `IFACE_ARRIVAL USB_DEVICE` |
| 13:11:17.433 | `IFACE_ARRIVAL DISK` |
| 13:11:17.467 | `IFACE_ARRIVAL VOLUME` |
| 13:11:17.560 | `VOLUME_MOUNTED E` |
| 13:11:17.93–18.00 | WPD interfaces |

The hub fetches the device descriptor, configuration descriptor, serial string, MS OS string (index
0xEE) and BOS during enumeration, **before** the PDO is reported. The hub IOCTLs can therefore
answer at least ~145 ms before the `USB_DEVICE` notification arrives. No fixed sleep is needed. Use
bounded retries instead (section 8).

---

## 2. CfgMgr32

windows-sys features: `Win32_Devices_DeviceAndDriverInstallation`, `Win32_Devices_Properties` (the
DEVPKEY constants and the `*_PropertyW` functions), `Win32_System_Registry` (`CM_Open_DevNode_Key`),
`Win32_Foundation`.

- In **0.61** `DEVPROPKEY` is `windows_sys::Win32::Foundation::DEVPROPKEY`.
- In **0.59** it is `windows_sys::Win32::Devices::Properties::DEVPROPKEY`.
- `DEVPROPTYPE` (u32) is in `Win32::Devices::Properties`.
- `CONFIGRET` (u32) and `CR_*`, `CM_*` constants are in `Win32::Devices::DeviceAndDriverInstallation`.
- `DEVINST` is a plain `u32`.

### 2.1 Prototypes (all in `windows_sys::Win32::Devices::DeviceAndDriverInstallation`)

```c
CONFIGRET CM_Get_Device_ID_List_SizeW(PULONG pulLen /*chars incl. final double NUL*/, PCWSTR pszFilter, ULONG ulFlags);
CONFIGRET CM_Get_Device_ID_ListW(PCWSTR pszFilter, PZZWSTR Buffer, ULONG BufferLen /*chars*/, ULONG ulFlags);
CONFIGRET CM_Locate_DevNodeW(PDEVINST pdnDevInst, DEVINSTID_W pDeviceID, ULONG ulFlags);
CONFIGRET CM_Get_DevNode_PropertyW(DEVINST dnDevInst, const DEVPROPKEY *PropertyKey, DEVPROPTYPE *PropertyType,
                                   PBYTE PropertyBuffer, PULONG PropertyBufferSize /*bytes, in/out*/, ULONG ulFlags /*0*/);
CONFIGRET CM_Get_DevNode_Property_Keys(DEVINST dnDevInst, DEVPROPKEY *PropertyKeyArray, PULONG PropertyKeyCount, ULONG ulFlags /*0*/);
CONFIGRET CM_Get_Parent (PDEVINST pdnDevInst, DEVINST dnDevInst, ULONG ulFlags /*0*/);
CONFIGRET CM_Get_Child  (PDEVINST pdnDevInst, DEVINST dnDevInst, ULONG ulFlags /*0*/);
CONFIGRET CM_Get_Sibling(PDEVINST pdnDevInst, DEVINST dnDevInst, ULONG ulFlags /*0*/);
CONFIGRET CM_Get_Device_ID_Size(PULONG pulLen /*chars, EXCLUDING NUL*/, DEVINST dnDevInst, ULONG ulFlags);
CONFIGRET CM_Get_Device_IDW(DEVINST dnDevInst, PWSTR Buffer, ULONG BufferLen /*chars; pass len+1*/, ULONG ulFlags);
CONFIGRET CM_Get_DevNode_Status(PULONG pulStatus /*DN_*/, PULONG pulProblemNumber /*CM_PROB_*/, DEVINST dnDevInst, ULONG ulFlags);
CONFIGRET CM_Get_Device_Interface_List_SizeW(PULONG pulLen, LPGUID InterfaceClassGuid, DEVINSTID_W pDeviceID /*NULL=all*/, ULONG ulFlags);
CONFIGRET CM_Get_Device_Interface_ListW(LPGUID InterfaceClassGuid, DEVINSTID_W pDeviceID, PZZWSTR Buffer, ULONG BufferLen /*chars*/, ULONG ulFlags);
CONFIGRET CM_Get_Device_Interface_PropertyW(LPCWSTR pszDeviceInterface, const DEVPROPKEY*, DEVPROPTYPE*, PBYTE, PULONG, ULONG);
CONFIGRET CM_Open_DevNode_Key(DEVINST dnDevNode, REGSAM samDesired, ULONG ulHardwareProfile /*0*/, REGDISPOSITION Disposition,
                              PHKEY phkDevice, ULONG ulFlags /*CM_REGISTRY_HARDWARE|SOFTWARE*/);   // needs Win32_System_Registry
DWORD     CM_MapCrToWin32Err(CONFIGRET CmReturnCode, DWORD DefaultErr);
```

`DEVPROPKEY` is `{ GUID fmtid (16 bytes); ULONG pid (4 bytes) }`: 20 bytes, alignment 4. Verified
`Marshal.SizeOf == 20`.

**Two-call pattern (verified):** pass a NULL buffer and size 0. You get `CR_BUFFER_SMALL` (0x1A)
plus the required size. Allocate and call again. For interface lists, **loop while the second call
returns `CR_BUFFER_SMALL`**: Microsoft documents that the list can grow between the two calls
(https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_get_device_interface_listw).
A missing property returns `CR_NO_SUCH_VALUE` (0x25). Seen for `BusReportedDeviceDesc` on root hubs.

### 2.2 Constants (from `cfgmgr32.h`, cross-checked with windows-sys)

| Name | Value | | Name | Value |
|---|---|---|---|---|
| `CR_SUCCESS` | 0x00 | | `CM_GETIDLIST_FILTER_ENUMERATOR` | 0x001 |
| `CR_INVALID_POINTER` | 0x03 | | `CM_GETIDLIST_FILTER_SERVICE` | 0x002 |
| `CR_INVALID_FLAG` | 0x04 | | `CM_GETIDLIST_FILTER_EJECTRELATIONS` | 0x004 |
| `CR_INVALID_DEVNODE` | 0x05 | | `CM_GETIDLIST_FILTER_REMOVALRELATIONS` | **0x008** |
| `CR_NO_SUCH_DEVNODE` | 0x0D | | `CM_GETIDLIST_FILTER_POWERRELATIONS` | 0x010 |
| `CR_FAILURE` | 0x13 | | `CM_GETIDLIST_FILTER_BUSRELATIONS` | 0x020 |
| `CR_BUFFER_SMALL` | 0x1A | | `CM_GETIDLIST_FILTER_TRANSPORTRELATIONS` | 0x080 |
| `CR_NO_REGISTRY_HANDLE` | 0x1C | | `CM_GETIDLIST_FILTER_PRESENT` | **0x100** |
| `CR_REGISTRY_ERROR` | 0x1D | | `CM_GETIDLIST_FILTER_CLASS` | 0x200 (filter = `"{class-guid}"`) |
| `CR_INVALID_DEVICE_ID` | 0x1E | | `CM_GET_DEVICE_INTERFACE_LIST_PRESENT` | 0 |
| `CR_INVALID_DATA` | 0x1F | | `CM_GET_DEVICE_INTERFACE_LIST_ALL_DEVICES` | 1 |
| `CR_NO_SUCH_VALUE` | 0x25 | | `CM_LOCATE_DEVNODE_NORMAL` / `_PHANTOM` | 0 / 1 |
| `CR_NO_SUCH_REGISTRY_KEY` | 0x2E | | `CM_REGISTRY_HARDWARE` / `_SOFTWARE` | 0 / 1 |
| `CR_ACCESS_DENIED` | 0x33 | | `RegDisposition_OpenAlways` / `_OpenExisting` | 0 / 1 (always use 1) |
| `CR_INVALID_PROPERTY` | 0x35 | | `KEY_READ` | 0x20019 |
| `CR_NO_SUCH_DEVICE_INTERFACE` | 0x37 | | `MAX_DEVICE_ID_LEN` | 200 |

### 2.3 Listing present USB devices (verified)

```
CM_Get_Device_ID_List_SizeW(&len, L"USB", CM_GETIDLIST_FILTER_ENUMERATOR | CM_GETIDLIST_FILTER_PRESENT /*0x101*/)
CM_Get_Device_ID_ListW(L"USB", buf, len, 0x101)   -> REG_MULTI_SZ-style list of instance IDs
```

The list includes root hubs (`USB\ROOT_HUB30\...`), hub children (`USB\VID_x&PID_y\serial-or-generated`)
and composite functions (`USB\VID_x&PID_y&MI_nn\...`). Other useful enumerators are `USBSTOR`,
`HID`, `SWD`, `STORAGE`, `SCSI` (UASP disks). Leave out `PRESENT` to get history and open those
devnodes with `CM_LOCATE_DEVNODE_PHANTOM` (section 2.6). The `CLASS` filter takes a class GUID
string, for example `"{4d36e972-e325-11ce-bfc1-08002be10318}"` for Net (verified: 25 present).

### 2.4 Property keys (verified against `devpkey.h`. "Obs." = type observed by the probe)

Fmtid groups:

- **A** = `a45c254e-df1c-4efd-8020-67d146a850e0`
- **B** = `4340a6c5-93fa-4706-972c-7b648008a5a7`
- **C** = `540b947e-8b40-45bc-a8a2-6a0b894cbda2`
- **D** = `83da6326-97a6-4088-9453-a1923f573b29`
- **E** = `a8b865dd-2e3d-4094-ad97-e593a70c75d6`
- **F** = `78c34fc8-104a-4aca-9ea4-524d52996e57`
- **G** = `8c7ed206-3f8a-4827-b3ab-ae9e1faefc6c`

All are `windows_sys::Win32::Devices::Properties::DEVPKEY_*`.

| DEVPKEY_ | fmtid | pid | DEVPROPTYPE | Notes |
|---|---|---|---|---|
| `NAME` | `b725f130-47ef-101a-a5f1-02608c9eebac` | 10 | STRING | display name |
| `Device_DeviceDesc` | A | 2 | STRING | INF description, e.g. "USB Mass Storage Device" |
| `Device_HardwareIds` | A | 3 | STRING_LIST | `USB\VID_346D&PID_5678&REV_0320`, `USB\VID_346D&PID_5678` |
| `Device_CompatibleIds` | A | 4 | STRING_LIST | `USB\Class_08&SubClass_06&Prot_50`, ... (interface triple!) |
| `Device_Service` | A | 6 | STRING | function driver service (`USBSTOR`, `HidUsb`, `usbccgp`, `BTHUSB`) |
| `Device_Class` | A | 9 | STRING | `USB`, `HIDClass`, `DiskDrive`, `Camera` |
| `Device_ClassGuid` | A | 10 | GUID | |
| `Device_Driver` | A | 11 | STRING | `{class-guid}\NNNN`. Equals the hub's DRIVERKEY_NAME |
| `Device_ConfigFlags` | A | 12 | UINT32 | `CONFIGFLAG_*` (0x1 disabled, 0x40 failed install, 0x20 reinstall, 0x400 finish install) |
| `Device_Manufacturer` | A | 13 | STRING | **from the INF**, not the device ("Compatible USB storage device") |
| `Device_FriendlyName` | A | 14 | STRING | e.g. "VendorC ProductCode USB Device" |
| `Device_LocationInfo` | A | 15 | STRING | hub child: `Port_#0003.Hub_#0002`. MI child: `0000.0014.0000.008.000...` |
| `Device_PDOName` | A | 16 | STRING | `\Device\USBPDO-3` |
| `Device_Capabilities` | A | 17 | UINT32 | `CM_DEVCAP_*`: 0x1 Lock, 0x2 Eject, 0x4 Removable, 0x8 Dock, **0x10 UniqueID**, 0x20 SilentInstall, 0x40 RawDeviceOK, 0x80 SurpriseRemovalOK, 0x100 HwDisabled, 0x200 NonDynamic, 0x400 SecureDevice |
| `Device_UINumber` | A | 18 | UINT32 | |
| `Device_UpperFilters` / `LowerFilters` | A | 19 / 20 | STRING_LIST | |
| `Device_BusTypeGuid` | A | 21 | GUID | USB = `{9d7debbc-c85d-11d1-9eb4-006008c3a19a}` (`GUID_BUS_TYPE_USB`) |
| `Device_LegacyBusType` | A | 22 | UINT32 | `INTERFACE_TYPE` (observed 15 = PNPBus for USB) |
| `Device_BusNumber` | A | 23 | UINT32 | |
| `Device_EnumeratorName` | A | 24 | STRING | `USB`, `USBSTOR`, `HID` |
| `Device_Address` | A | 30 | UINT32 (obs. 0x7. The docs page says INT32) | **hub child: the 1-based hub port** (verified via DRIVERKEY_NAME) |
| `Device_PowerData` | A | 32 | BINARY | `CM_POWER_DATA` (56 bytes): `PD_MostRecentPowerState` @4 (1=D0 … 4=D3) |
| `Device_RemovalPolicy` | A | 33 | UINT32 | 1 no removal, 2 orderly, 3 surprise |
| `Device_InstallState` | A | 36 | UINT32 | 0 installed, 1 needs reinstall, 2 failed install, 3 finish install |
| `Device_LocationPaths` | A | 37 | STRING_LIST | `PCIROOT(0)#PCI(1400)#USBROOT(0)#USB(3)` (port chain), ACPI path |
| `Device_BaseContainerId` | A | 38 | GUID | |
| `Device_DevNodeStatus` | B | 2 | UINT32 | same as `CM_Get_DevNode_Status` `DN_*` |
| `Device_ProblemCode` | B | 3 | UINT32 | `CM_PROB_*` |
| `Device_EjectionRelations` | B | 4 | STRING_LIST | |
| `Device_RemovalRelations` | B | 5 | STRING_LIST | **disk: its `STORAGE\Volume\...` devnodes** (verified) |
| `Device_PowerRelations` | B | 6 | STRING_LIST | |
| `Device_BusRelations` | B | 7 | STRING_LIST | children |
| `Device_Parent` | B | 8 | STRING | |
| `Device_Children` | B | 9 | STRING_LIST | |
| `Device_Siblings` | B | 10 | STRING_LIST | |
| `Device_ProblemStatus` | B | 12 | NTSTATUS | |
| `Device_BusReportedDeviceDesc` | C | 4 | STRING | **the device's own iProduct string**, cached at enumeration ("Disk 20", "N-KEY Device") |
| `Device_IsPresent` | C | 5 | BOOLEAN | |
| `Device_HasProblem` | C | 6 | BOOLEAN | |
| `Device_ConfigurationId` | C | 7 | STRING | `usbstor.inf:USB\Class_08&SubClass_06&Prot_50,USBSTOR_BULK.NT` |
| `Device_PhysicalDeviceLocation` | C | 9 | BINARY | ACPI `_PLD` buffer (port panel/position) |
| `Device_BiosDeviceName` | C | 10 | STRING | `\_SB.PC00.RP25.PXSX.TBDU.XHCI.RHUB.SS01` |
| `Device_DriverProblemDesc` | C | 11 | STRING | |
| `Device_Stack` | C | 14 | STRING_LIST | **driver stack**, top first: `\Driver\HidUsb \| \Driver\USBPcap \| \Driver\ACPI \| \Driver\USBHUB3` |
| `Device_FirmwareVersion` | C | 18 | STRING | |
| `Device_SessionId` | D | 6 | UINT32 | |
| `Device_InstallDate` | D | 100 | FILETIME | |
| `Device_FirstInstallDate` | D | 101 | FILETIME | first time this exact device was seen |
| `Device_LastArrivalDate` | D | 102 | FILETIME | |
| `Device_LastRemovalDate` | D | 103 | FILETIME | |
| `Device_DriverDate` | E | 2 | FILETIME | |
| `Device_DriverVersion` | E | 3 | STRING | |
| `Device_DriverDesc` | E | 4 | STRING | |
| `Device_DriverInfPath` | E | 5 | STRING | `usbstor.inf`, or `oemNN.inf` (third-party) |
| `Device_DriverInfSection` | E | 6 | STRING | |
| `Device_MatchingDeviceId` | E | 8 | STRING | the hardware or compatible ID that matched the INF |
| `Device_DriverProvider` | E | 9 | STRING | |
| `Device_DriverRank` | E | 14 | UINT32 | |
| `Device_InstanceId` | F | 256 | STRING | |
| `Device_Model` | F | 39 | STRING | often absent on USB |
| `Device_ContainerId` | G | 2 | GUID | groups all devnodes of one physical device |
| `Device_InLocalMachineContainer` | G | 4 | BOOLEAN | |
| `Device_SafeRemovalRequired` | `afd97640-86a3-4210-b67c-289c41aabe55` | 2 | BOOLEAN | |
| `Device_Reported` / `Device_Legacy` | `80497100-8c73-48b9-aad9-ce387e19c56e` | 2 / 3 | BOOLEAN | |

`CM_Get_DevNode_Property_Keys` also returns undocumented keys. Seen here:

- `{83da6326-...},3`: driver-package string
- `{83da6326-...},10`: a parent-ID string
- `{8dbc9c86-97a9-4bff-9bc6-bfe95d3e6dad},2..16`: `PKEY_Devices_Panel_*` from `devpkey.h`
- `{b5a825b8-3907-40b5-abca-8451e2453d5f},3`

Show unknown keys as `{fmtid},pid` and decode them by type.

### 2.5 DEVPROPTYPE codes and decoding (`devpropdef.h`)

| Type | Value | Decode |
|---|---|---|
| EMPTY / NULL | 0x00 / 0x01 | no data |
| SBYTE / BYTE | 0x02 / 0x03 | 1 byte |
| INT16 / UINT16 | 0x04 / 0x05 | 2 bytes LE |
| INT32 / UINT32 | 0x06 / 0x07 | 4 bytes LE |
| INT64 / UINT64 | 0x08 / 0x09 | 8 bytes LE |
| FLOAT / DOUBLE | 0x0A / 0x0B | IEEE |
| DECIMAL | 0x0C | 16 bytes |
| **GUID** | 0x0D | 16 bytes, Windows mixed-endian: u32 LE, u16 LE, u16 LE, 8 raw bytes |
| CURRENCY / DATE | 0x0E / 0x0F | i64 / f64 OLE date |
| **FILETIME** | 0x10 | u64 LE, 100 ns ticks since 1601-01-01 UTC (`unix = ft/10_000_000 - 11_644_473_600`) |
| **BOOLEAN** | 0x11 | 1 byte: `DEVPROP_TRUE` = 0xFF (observed), FALSE = 0x00. Treat nonzero as true |
| **STRING** | 0x12 | UTF-16LE, NUL-terminated. The size includes the NUL. Trim at the first NUL |
| SECURITY_DESCRIPTOR / _STRING | 0x13 / 0x14 | self-relative SD / SDDL string |
| DEVPROPKEY / DEVPROPTYPE | 0x15 / 0x16 | 20 bytes / u32 |
| ERROR / NTSTATUS | 0x17 / 0x18 | u32 |
| STRING_INDIRECT | 0x19 | UTF-16 `@dll,-id` (show raw) |
| modifier ARRAY / LIST | 0x1000 / 0x2000 | `type & 0xF000`. Base type is `type & 0x0FFF` |
| **STRING_LIST** | 0x2012 | UTF-16 multi-sz: split on NUL, stop at an empty string |
| **BINARY** | 0x1003 | BYTE array: show hex. Known: PowerData, PhysicalDeviceLocation |

Always check `returned_size` against the minimum size for the type before reading.

### 2.6 Status, problem codes, history

`DN_*` (`cfg.h`):

| Bit | Name | Bit | Name |
|---|---|---|---|
| 0x00000001 | ROOT_ENUMERATED | 0x00002000 | DISABLEABLE |
| 0x00000002 | DRIVER_LOADED | 0x00004000 | REMOVABLE |
| 0x00000004 | ENUM_LOADED | 0x00008000 | PRIVATE_PROBLEM |
| 0x00000008 | STARTED | 0x00010000 | MF_PARENT / QUERY_REMOVE_PENDING |
| 0x00000010 | MANUAL | 0x00020000 | MF_CHILD / QUERY_REMOVE_ACTIVE |
| 0x00000020 | NEED_TO_ENUM | 0x00040000 | WILL_BE_REMOVED |
| 0x00000040 | NOT_FIRST_TIME / DRIVER_BLOCKED | 0x00080000 | NOT_FIRST_TIMEE |
| 0x00000080 | HARDWARE_ENUM | 0x00100000 | STOP_FREE_RES |
| 0x00000100 | LIAR / NEED_RESTART | 0x00200000 | REBAL_CANDIDATE |
| 0x00000200 | HAS_MARK / CHILD_WITH_INVALID_ID | 0x00400000 | BAD_PARTIAL |
| **0x00000400** | **HAS_PROBLEM** | 0x00800000 | NT_ENUMERATOR |
| 0x00000800 | FILTERED | 0x01000000 | NT_DRIVER |
| 0x00001000 | MOVED / LEGACY_DRIVER | 0x02000000 | NEEDS_LOCKING / DEVICE_DISCONNECTED |
| | | 0x04000000 | ARM_WAKEUP |
| | | 0x08000000 / 0x10000000 | APM_ENUMERATOR / APM_DRIVER |
| | | 0x20000000 | SILENT_INSTALL |
| | | 0x40000000 | NO_SHOW_IN_DM |
| | | 0x80000000 | BOOT_LOG_PROB |

Observed: a started device shows `0x0180200A` (DRIVER_LOADED | STARTED | DISABLEABLE | NT_ENUMERATOR | NT_DRIVER).

`CM_PROB_*` (problem number = Device Manager "Code N"):

| Code | Name | Code | Name |
|---|---|---|---|
| 0x01 | NOT_CONFIGURED | 0x1E | CANT_SHARE_IRQ |
| 0x02 | DEVLOADER_FAILED | 0x1F | FAILED_ADD |
| 0x03 | OUT_OF_MEMORY | 0x20 | DISABLED_SERVICE |
| 0x04 | ENTRY_IS_WRONG_TYPE | 0x21 | TRANSLATION_FAILED |
| 0x05 | LACKED_ARBITRATOR | 0x22 | NO_SOFTCONFIG |
| 0x06 | BOOT_CONFIG_CONFLICT | 0x23 | BIOS_TABLE |
| 0x07 | FAILED_FILTER | 0x24 | IRQ_TRANSLATION_FAILED |
| 0x08 | DEVLOADER_NOT_FOUND | 0x25 | FAILED_DRIVER_ENTRY |
| 0x09 | INVALID_DATA | 0x26 | DRIVER_FAILED_PRIOR_UNLOAD |
| 0x0A | FAILED_START | 0x27 | DRIVER_FAILED_LOAD |
| 0x0B | LIAR | 0x28 | DRIVER_SERVICE_KEY_INVALID |
| 0x0C | NORMAL_CONFLICT | 0x29 | LEGACY_SERVICE_NO_DEVICES |
| 0x0D | NOT_VERIFIED | 0x2A | DUPLICATE_DEVICE |
| 0x0E | NEED_RESTART | 0x2B | FAILED_POST_START |
| 0x0F | REENUMERATION | 0x2C | HALTED |
| 0x10 | PARTIAL_LOG_CONF | 0x2D | PHANTOM |
| 0x11 | UNKNOWN_RESOURCE | 0x2E | SYSTEM_SHUTDOWN |
| 0x12 | REINSTALL | 0x2F | HELD_FOR_EJECT |
| 0x13 | REGISTRY | 0x30 | DRIVER_BLOCKED |
| 0x14 | VXDLDR | 0x31 | REGISTRY_TOO_LARGE |
| 0x15 | WILL_BE_REMOVED | 0x32 | SETPROPERTIES_FAILED |
| 0x16 | DISABLED | 0x33 | WAITING_ON_DEPENDENCY |
| 0x17 | DEVLOADER_NOT_READY | 0x34 | UNSIGNED_DRIVER |
| 0x18 | DEVICE_NOT_THERE | 0x35 | USED_BY_DEBUGGER |
| 0x19 | MOVED | 0x36 | DEVICE_RESET |
| 0x1A | TOO_EARLY | 0x37 | CONSOLE_LOCKED |
| 0x1B | NO_VALID_LOG_CONF | 0x38 | NEED_CLASS_CONFIG |
| 0x1C | FAILED_INSTALL ("Code 28") | 0x39 | GUEST_ASSIGNMENT_FAILED |
| 0x1D | HARDWARE_DISABLED | | |

For USB, `0x2B`, `0x0A` and `0x1C` are typical for broken or malicious descriptors.
Messages: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/device-manager-error-messages

**History (verified):** devnodes that are no longer present can be opened with
`CM_LOCATE_DEVNODE_PHANTOM`. Their stored properties remain readable. `CM_Get_DevNode_Status`
returns `CR_NO_SUCH_DEVNODE`. The evidence drive on this machine returned 59 keys, including:

- `BusReportedDeviceDesc` = "Disk 20"
- `Capabilities` = 0x94 (Removable | UniqueID | SurpriseRemovalOK)
- `LocationInfo` = `Port_#0003.Hub_#0002`
- `BiosDeviceName` = `...XHCI.RHUB.SS01`
- `LastArrivalDate` = 2026-12-12T13:11:17.2525Z, `LastRemovalDate` = 13:24:04.6969Z
- `ContainerId` = `{f3840497-00be-5b7c-8a5d-47f07d8ca5db}`
- the USBSTOR child `FriendlyName` = "VendorC ProductCode USB Device"

### 2.7 Where the "serial number" comes from

| Source | Valid when | Notes |
|---|---|---|
| Last component of the USB instance ID (`...\FC134DFC01243`) | `Device_Capabilities & CM_DEVCAP_UNIQUEID (0x10)` | Otherwise the hub generated it (`5&274d72c6&0&3`), i.e. the device has no usable serial. Verified: evidence 0x94 has UniqueID. The keyboard and webcam use generated IDs. |
| `iSerialNumber` string via hub IOCTL (section 3) | iSerialNumber != 0 and the device is awake | live, raw UTF-16 |
| `STORAGE_DEVICE_DESCRIPTOR.SerialNumberOffset` (USBSTOR) | mass storage | ANSI. Usually derived from iSerial, sometimes reformatted |
| `HidD_GetSerialNumberString` | HID | fails with 87 if the device has none (verified) |

Format of the IDs: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/standard-usb-identifiers

---

## 3. USB descriptors from user mode (hub IOCTLs)

windows-sys: everything below is in `windows_sys::Win32::Devices::Usb` (feature `Win32_Devices_Usb`).
Open and IO calls need:

- `CreateFileW`: `Win32::Storage::FileSystem`, features `Win32_Storage_FileSystem` + `Win32_Security`
- `DeviceIoControl`: `Win32::System::IO`, feature `Win32_System_IO`

### 3.1 Finding the parent hub and port (verified)

1. Find the hub-child devnode `dn` (section 1.3).
2. `CM_Get_Parent(&hubDn, dn)`, then `CM_Get_Device_IDW(hubDn)`, then
   `CM_Get_Device_Interface_ListW(&GUID_DEVINTERFACE_USB_HUB, hubId, ..., PRESENT)`. The first
   string is the hub path, e.g. `\\?\USB#ROOT_HUB30#4&32051b5f&0&0#{f18a0e88-c30c-11d0-8815-00a0c906bed8}`.
3. Port = `DEVPKEY_Device_Address` (UINT32) on `dn`. This is the 1-based `ConnectionIndex`.
   Cross-checks:
   - `LocationInfo` = `Port_#NNNN.Hub_#MMMM` (NNNN = port). Only present on hub children.
   - The last `USB(n)` in `LocationPaths`.
   - **Authoritative:** `IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME(port)` must equal
     `DEVPKEY_Device_Driver` of `dn`. Verified 3/3 (keyboard port 3, BT port 14, webcam port 8).
4. Composite functions (`&MI_nn`): `Address` and `LocationInfo` describe the *function*. Walk to
   the composite parent first. Root hubs have no hub parent (their parent is the PCI xHCI).

USBView goes top-down instead (host controllers, then `IOCTL_USB_GET_ROOT_HUB_NAME`, then
`EnumerateHubPorts`), and maps each port back to a devnode through `DRIVERKEY_NAME`
(https://github.com/microsoft/Windows-driver-samples/blob/main/usb/usbview/enum.c).

### 3.2 Opening the hub

- USBView opens hubs and host controllers with
  `CreateFile(path, GENERIC_WRITE, FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL)` (enum.c,
  `EnumerateHub` / `EnumerateHostControllers`).
- **Verified non-admin on Win11:** `0`, `GENERIC_READ`, `GENERIC_READ|GENERIC_WRITE` and
  `GENERIC_WRITE` all open successfully.
- **Every hub IOCTL in this section works through a 0-access handle** (`out_hub0.txt`).
- **Recommended:** `CreateFileW(hubPath, 0, FILE_SHARE_READ|FILE_SHARE_WRITE, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL)`.
  The USB IOCTLs are `FILE_ANY_ACCESS`. Use OVERLAPPED so a hostile device that NAKs control
  transfers cannot hang your thread: wait with `GetOverlappedResultEx(timeout)`, then `CancelIoEx`.
  The overlapped variant was not exercised by the probe, which used synchronous handles.
- Host controllers also opened fine with `GENERIC_WRITE`/`FILE_SHARE_WRITE` or with 0 access.

### 3.3 IOCTL codes

All are `CTL_CODE(FILE_DEVICE_USB=0x22, fn, METHOD_BUFFERED, FILE_ANY_ACCESS)`. Values were checked
against windows-sys.

| IOCTL | fn | Hex | Sent to |
|---|---|---|---|
| `IOCTL_USB_GET_NODE_INFORMATION` | 258 | `0x00220408` | hub |
| `IOCTL_USB_GET_ROOT_HUB_NAME` (= HCD_GET_ROOT_HUB_NAME) | 258 | `0x00220408` | host controller (same number, different target) |
| `IOCTL_USB_GET_NODE_CONNECTION_INFORMATION` (legacy) | 259 | `0x0022040C` | hub |
| `IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION` | 260 | `0x00220410` | hub |
| `IOCTL_USB_GET_NODE_CONNECTION_NAME` (downstream hub name) | 261 | `0x00220414` | hub |
| `IOCTL_USB_GET_NODE_CONNECTION_DRIVERKEY_NAME` | 264 | `0x00220420` | hub |
| `IOCTL_GET_HCD_DRIVERKEY_NAME` | 265 | `0x00220424` | host controller |
| `IOCTL_USB_GET_HUB_CAPABILITIES` | 271 | `0x0022043C` | hub |
| `IOCTL_USB_GET_NODE_CONNECTION_ATTRIBUTES` | 272 | `0x00220440` | hub |
| `IOCTL_USB_HUB_CYCLE_PORT` | 273 | `0x00220444` | **never send (re-enumerates the device)** |
| `IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX` | 274 | `0x00220448` | hub |
| `IOCTL_USB_RESET_HUB` | 275 | `0x0022044C` | **never send** |
| `IOCTL_USB_GET_HUB_CAPABILITIES_EX` | 276 | `0x00220450` | hub |
| `IOCTL_USB_GET_HUB_INFORMATION_EX` | 277 | `0x00220454` | hub |
| `IOCTL_USB_GET_PORT_CONNECTOR_PROPERTIES` | 278 | `0x00220458` | hub |
| `IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX_V2` | 279 | `0x0022045C` | hub |
| `IOCTL_USB_GET_TRANSPORT_CHARACTERISTICS` | 281 | `0x00220464` | hub |
| `IOCTL_USB_GET_DEVICE_CHARACTERISTICS` | 288 | `0x00220480` | hub |

`usbioctl.h` wraps these structs in `#include <pshpack1.h>`: **Pack = 1**. windows-sys declares
them `#[repr(C, packed(1))]`. **Rust warning:** never take references to fields of packed structs.
Prefer parsing the returned `Vec<u8>` with explicit little-endian reads at the offsets below. The
probe does exactly this.

### 3.4 Struct layouts (Pack = 1, little-endian)

**`USB_DEVICE_DESCRIPTOR`** (18 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 1 | bLength (18) |
| 1 | 1 | bDescriptorType (1) |
| 2 | 2 | bcdUSB |
| 4 | 1 | bDeviceClass |
| 5 | 1 | bDeviceSubClass |
| 6 | 1 | bDeviceProtocol |
| 7 | 1 | bMaxPacketSize0 |
| 8 | 2 | idVendor |
| 10 | 2 | idProduct |
| 12 | 2 | bcdDevice |
| 14 | 1 | iManufacturer |
| 15 | 1 | iProduct |
| 16 | 1 | iSerialNumber |
| 17 | 1 | bNumConfigurations |

**`USB_NODE_CONNECTION_INFORMATION_EX`** (IOCTL 0x220448). Use the same buffer for in and out. Set
ConnectionIndex.

| Off | Size | Field |
|---|---|---|
| 0 | 4 | ConnectionIndex (in, 1-based port) |
| 4 | 18 | DeviceDescriptor (above; cached by the hub) |
| 22 | 1 | CurrentConfigurationValue |
| 23 | 1 | Speed: `USB_DEVICE_SPEED` 0 Low, 1 Full, 2 High, 3 Super |
| 24 | 1 | DeviceIsHub |
| 25 | 2 | DeviceAddress |
| 27 | 4 | NumberOfOpenPipes |
| 31 | 4 | ConnectionStatus (`USB_CONNECTION_STATUS`) |
| 35 | 11·n | PipeList[n]: `USB_PIPE_INFO` = endpoint descriptor (7) + ScheduleOffset u32 @7 |

- C `sizeof` = **35** (`PipeList[0]`). windows-sys `size_of` = **46** (`PipeList: [_; 1]`).
- Allocate **35 + 11·32 = 387** bytes (a device has at most 30 endpoints besides EP0). USBView
  uses 30 pipes.
- Returned bytes = 35 + 11·NumberOfOpenPipes. Verified: 35, 46, 90.
- A buffer smaller than 35 bytes gives **122**.
- `ConnectionStatus` values:
  - 0 NoDeviceConnected
  - 1 DeviceConnected
  - 2 DeviceFailedEnumeration
  - 3 DeviceGeneralFailure
  - 4 DeviceCausedOvercurrent
  - 5 DeviceNotEnoughPower
  - 6 DeviceNotEnoughBandwidth
  - 7 DeviceHubNestedTooDeeply
  - 8 DeviceInLegacyHub
  - 9 DeviceEnumerating
  - 10 DeviceReset
- Speed: the hub may report a SuperSpeed device as `UsbHighSpeed` (2) in `_EX`. Correct it with
  `_EX_V2`, as USBView does (`if Speed==High && V2 flags SS → Speed = UsbSuperSpeed`). Not
  reproduced here (no SuperSpeed device).

**`USB_NODE_CONNECTION_INFORMATION_EX_V2`** (IOCTL 0x22045C), 16 bytes, in/out:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | ConnectionIndex |
| 4 | 4 | Length (must be 16) |
| 8 | 4 | SupportedUsbProtocols (in: protocols you ask about; out: what the port supports). bit0 Usb110, bit1 Usb200, bit2 Usb300 |
| 12 | 4 | Flags (out): bit0 DeviceIsOperatingAtSuperSpeedOrHigher, bit1 DeviceIsSuperSpeedCapableOrHigher, bit2 DeviceIsOperatingAtSuperSpeedPlusOrHigher, bit3 DeviceIsSuperSpeedPlusCapableOrHigher |

Verified: in = 0x7, out = 0x3 on the USB2 ports (HS03/HS08/HS14), so the port is USB 2 only and
Flags = 0. USBView sends `Usb300 = 1` only.

**`USB_DESCRIPTOR_REQUEST`** (IOCTL 0x220410). One buffer of `12 + wLength` bytes, used for both
in and out:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | ConnectionIndex |
| 4 | 1 | SetupPacket.bmRequest (0x80 = device-to-host, standard, device) |
| 5 | 1 | SetupPacket.bRequest (6 = GET_DESCRIPTOR) |
| 6 | 2 | SetupPacket.wValue = (descriptorType << 8) \| descriptorIndex |
| 8 | 2 | SetupPacket.wIndex = LANGID for strings, interface number for class descriptors, else 0 |
| 10 | 2 | SetupPacket.wLength = bytes wanted |
| 12 | n | Data[] (out) |

- C `sizeof` = 12, windows-sys `size_of` = 13 (`Data: [u8;1]`).
- `BytesReturned` = 12 + actual descriptor bytes.
- USBView leaves bmRequest/bRequest at 0 (memset). Verified: 0 and 0x80/6 behave identically.
- A 12-byte (header-only) buffer gives **122**.

**`USB_NODE_INFORMATION`** (IOCTL 0x220408 on a hub), 76 bytes:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | NodeType (0 UsbHub, 1 UsbMIParent) |
| 4 | 71 | USB_HUB_DESCRIPTOR: bDescriptorLength @4, bDescriptorType @5, **bNumberOfPorts @6**, wHubCharacteristics @7, bPowerOnToPowerGood @9, bHubControlCurrent @10, bRemoveAndPowerMask[64] @11 |
| 75 | 1 | HubIsBusPowered |

**`USB_HUB_INFORMATION_EX`** (IOCTL 0x220454, no input needed), 77 bytes returned:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | HubType (1 UsbRootHub, 2 Usb20Hub, 3 Usb30Hub) |
| 4 | 2 | **HighestPortNumber** (prefer over bNumberOfPorts on USB3 hubs) |
| 6 | 71 | union USB_HUB_DESCRIPTOR (71) / USB_30_HUB_DESCRIPTOR (12) |

**`USB_NODE_CONNECTION_DRIVERKEY_NAME`** (IOCTL 0x220420), two-pass:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | ConnectionIndex |
| 4 | 4 | ActualLength = total struct bytes incl. the UTF-16 string and its NUL |
| 8 | n | DriverKeyName (UTF-16) |

- Pass 1: a 10-byte buffer returns ActualLength (verified 98 = 8 + 45·2).
- Pass 2: a buffer of `ActualLength` bytes. The name is the bytes from offset 8 to ret, trimmed at NUL.
- An empty port returns **87**.

**`USB_NODE_CONNECTION_NAME`** (0x220414): same shape. `NodeName` @8 is the downstream hub's
symbolic name, valid only when `DeviceIsHub`. Prefix it with `\\.\`.

**`USB_ROOT_HUB_NAME`** (0x220408 on a host controller):

| Off | Size | Field |
|---|---|---|
| 0 | 4 | ActualLength |
| 4 | n | RootHubName (UTF-16, without `\\.\`) |

Two-pass, starting with a 6-byte buffer. Verified ActualLength = 142. Prepend `\\.\`.

**`USB_PORT_CONNECTOR_PROPERTIES`** (0x220458), 18-byte header, two-pass:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | ConnectionIndex |
| 4 | 4 | ActualLength |
| 8 | 4 | UsbPortProperties: bit0 PortIsUserConnectable, bit1 PortIsDebugCapable, bit2 PortHasMultipleCompanions, bit3 PortConnectorIsTypeC |
| 12 | 2 | CompanionIndex |
| 14 | 2 | CompanionPortNumber |
| 16 | n | CompanionHubSymbolicLinkName (UTF-16) |

Verified ActualLength = 18 and props = 0 on internal ports (from ACPI `_UPC`).

### 3.5 Descriptor reads (what USBView does, plus verified behaviour)

- **Configuration:** first request `wValue=0x0200`, `wLength=9`, and read `wTotalLength` @2. Then
  request `wTotalLength`. USBView rejects `wTotalLength < 9` and a returned length different from
  `wTotalLength` (enum.c `GetConfigDescriptor`). Verified for totals of 34, 200 and 669 bytes.
  **The hub serves this from its cache: it worked while the device was in D3.**
- **Strings:**
  - Index 0 (`wValue=0x0300`, `wIndex=0`) returns the LANGID array: `bString` @2, count =
    `(bLength-2)/2`. USBView: `numLanguageIDs = (bLength - 2) / 2`.
  - Then request `wValue = 0x0300 | idx` with `wIndex = LANGID` (usually 0x0409) and
    `wLength = 255`.
  - Validate `bDescriptorType == 3`, `2 <= bLength <= returned`, and an even length. Decode UTF-16LE
    from offset 2 for `(bLength-2) & ~1` bytes.
  - Read iManufacturer @14, iProduct @15 and iSerialNumber @16 from the cached device descriptor,
    plus iConfiguration (config @6), iInterface (interface @8) and iFunction (IAD @7).
  - USBView reads indexes 1..31 only for video-class devices (`NUM_STRING_DESC_TO_GET` = 32).
  - **Strings require a live control transfer.** Verified: ERROR_GEN_FAILURE (31) for the webcam
    in D3 and for BT in D2, even after a 500 ms retry. OK for the keyboard in D0. At arrival the
    device is in D0, so read strings then and cache them. The fallback is
    `DEVPKEY_Device_BusReportedDeviceDesc` (= iProduct, cached by the OS).
  - Index **0xEE** is the Microsoft OS String Descriptor. Verified: the keyboard returned
    `"MSFT100"` + vendor code. A non-MOD device STALLs, giving 31
    (https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/microsoft-defined-usb-descriptors).
- **BOS** (only if `bcdUSB > 0x0200`, as USBView does): request `wValue=0x0F00`, `wLength=5`, read
  `wTotalLength` @2 and `bNumDeviceCaps` @4, then request the full length. Verified while
  suspended:
  - BT: `05 0F 0C 00 01 | 07 10 02 0E 04 00 00`, a USB 2.0 Extension with bmAttributes 0x40E (LPM).
  - Webcam: a Platform capability with UUID `{D8DD60DF-4589-4CC7-9CD2-659D9E648A9F}` (MS OS 2.0).
- **HID report descriptor (type 0x22):** request `wValue=0x2200`, `wIndex=interfaceNumber`,
  `wLength` = `wDescriptorLength` from the HID class descriptor. **Verified: returned all 419
  bytes** (`06 89 FF 09 10 A1 01 85 A5 ...`) with bmRequest 0x81, 0x80 or 0. Prefer 0x81 (interface
  recipient). Only for USB HID; not available for Bluetooth or I2C HID.
- **Device qualifier (0x06)** on a full-speed-only device returns **31** (STALL). This is
  correct behaviour, not an error to surface.

### 3.6 Parsing the configuration descriptor (bounds-check everything)

Walk algorithm. This is safe for hostile input:

```
off = 0
while off + 2 <= len(cfg):
    bLength = cfg[off]; bType = cfg[off+1]
    if bLength < 2 or off + bLength > len(cfg): flag "malformed at off"; break    // USBView: bLength==0 stops; ValidateDescAddress
    require bLength >= minimum for bType before reading fields (table below); else show raw hex
    dispatch on bType using the class of the *current interface* for class-specific types
    off += bLength
also: cfg[2..4] (wTotalLength) must equal len(cfg) and the value from the 9-byte read
```

| Type | Name | Min len | Fields (offset: field) |
|---|---|---|---|
| 0x02 | CONFIGURATION | 9 | 2 wTotalLength · 4 bNumInterfaces · 5 bConfigurationValue · 6 iConfiguration · 7 bmAttributes (b7=1, b6 self-powered, b5 remote wakeup) · 8 bMaxPower (×2 mA USB2, ×8 mA SuperSpeed) |
| 0x04 | INTERFACE | 9 | 2 bInterfaceNumber · 3 bAlternateSetting · 4 bNumEndpoints · 5 bInterfaceClass · 6 bInterfaceSubClass · 7 bInterfaceProtocol · 8 iInterface |
| 0x05 | ENDPOINT | 7 (9 for audio 1.0) | 2 bEndpointAddress (b7 IN, b3..0 number) · 3 bmAttributes (b1..0: 0 control, 1 isoch, 2 bulk, 3 interrupt; isoch b3..2 sync, b5..4 usage) · 4 wMaxPacketSize (b10..0 size, b12..11 extra transactions per µframe) · 6 bInterval |
| 0x0B | INTERFACE ASSOCIATION (IAD) | 8 | 2 bFirstInterface · 3 bInterfaceCount · 4 bFunctionClass · 5 bFunctionSubClass · 6 bFunctionProtocol · 7 iFunction |
| 0x21 | HID (class) | 9 | 2 bcdHID · 4 bCountryCode · 5 bNumDescriptors · then n×3 bytes from 6: {bDescriptorType (0x22 report, 0x23 physical), wDescriptorLength}. Check `6 + 3n <= bLength` |
| 0x24 | CS_INTERFACE | 3 | 2 bDescriptorSubtype. Meaning depends on the current interface class. CDC (02): 0x00 Header, 0x01 Call Mgmt, 0x02 ACM, 0x06 Union. UVC VC (0E/01): 0x01 Header, 0x02 Input Terminal, 0x03 Output Terminal, 0x05 Processing Unit, 0x06 Extension Unit. UVC VS (0E/02): 0x01 Input Header, 0x04 Format Uncompressed, 0x05 Frame Uncompressed, 0x06 Format MJPEG, 0x07 Frame MJPEG, 0x0D Color Matching. Audio: per ADC spec |
| 0x25 | CS_ENDPOINT | 3 | class-specific |
| 0x30 | SUPERSPEED EP COMPANION | 6 | 2 bMaxBurst · 3 bmAttributes (bulk: b4..0 MaxStreams; isoch: b1..0 Mult, b7 SSP companion follows) · 4 wBytesPerInterval. Must directly follow an endpoint on SS devices |
| 0x31 | SSP ISOCH EP COMPANION | 8 | 4 dwBytesPerInterval |
| 0x08 / 0x09 / 0x0A | INTERFACE_POWER / OTG / DEBUG | - | rare. Show raw |
| other | - | - | show raw hex |

Separate requests, not part of the config descriptor: DEVICE_QUALIFIER 0x06,
OTHER_SPEED_CONFIGURATION 0x07, BOS 0x0F. Device capability descriptors are 0x10:

| bDevCapabilityType @2 | Capability |
|---|---|
| 0x02 | USB 2.0 Extension (bmAttributes u32 @3, bit1 = LPM) |
| 0x03 | SuperSpeed USB |
| 0x04 | Container ID (UUID @4) |
| 0x05 | Platform (UUID @4, e.g. MS OS 2.0 `{D8DD60DF-4589-4CC7-9CD2-659D9E648A9F}`, WebUSB `{3408B638-09A9-47A0-8BFD-A0768815B665}`) |
| 0x0A | SuperSpeedPlus |
| 0x0D | Billboard |

Do not trust `bNumInterfaces` / `bNumEndpoints`. Count what you actually parsed and flag mismatches
(a BadUSB indicator). windows-sys has `USB_INTERFACE_ASSOCIATION_DESCRIPTOR`,
`USB_SUPERSPEED_ENDPOINT_COMPANION_DESCRIPTOR`, `USB_BOS_DESCRIPTOR` and
`USB_DEVICE_CAPABILITY_*_DESCRIPTOR`. It has **no HID class descriptor struct**: hand-parse the
bytes as above.

### 3.7 Error cases (verified unless noted)

| Situation | Result |
|---|---|
| Port is empty (device unplugged mid-query) | `CONNECTION_INFORMATION_EX` succeeds with 35 bytes and ConnectionStatus 0 (zeroed descriptor). `GET_DESCRIPTOR` fails with **433** `ERROR_NO_SUCH_DEVICE`. `DRIVERKEY_NAME` fails with **87** |
| Port 0 or port > NumberOfPorts | **87** for every IOCTL |
| Output buffer too small (< 35 for CONNECTION_INFO_EX, 12 for a descriptor request) | **122** |
| Device STALLs the request (no such descriptor, no strings, qualifier on a FS device, index 0xEE without MOD) | **31** `ERROR_GEN_FAILURE` |
| Device selectively suspended (D2/D3), string request | **31**. Config, BOS and device descriptor still OK (cached) |
| A different device replaced ours on the same port | detect it: DRIVERKEY_NAME no longer equals `DEVPKEY_Device_Driver`, or VID/PID differ from the instance ID |
| Hub path gone (hub unplugged) | expect `CreateFileW` error 2 or 3, IOCTLs fail with 1167 `ERROR_DEVICE_NOT_CONNECTED` or 433 (not reproduced here) |
| Enumeration in progress | ConnectionStatus 9 (DeviceEnumerating) or 10 (DeviceReset): retry later |
| Failed device | ConnectionStatus 2–7. The devnode may have `CM_PROB_FAILED_POST_START`, or the hub may report "Unknown USB Device (Device Descriptor Request Failed)". Show it as hostile or broken |

---

## 4. HID

windows-sys: `windows_sys::Win32::Devices::HumanInterfaceDevice` (feature
`Win32_Devices_HumanInterfaceDevice`). In 0.59 the `HidD_*` functions return `BOOLEAN` (u8). In 0.61
they return `bool`. `HidP_*` return `NTSTATUS`. `HIDP_STATUS_SUCCESS = 0x00110000`.
`PHIDP_PREPARSED_DATA = isize`.

```c
void    HidD_GetHidGuid(LPGUID HidGuid);                                        // = GUID_DEVINTERFACE_HID
BOOLEAN HidD_GetAttributes(HANDLE HidDeviceObject, PHIDD_ATTRIBUTES Attributes); // set Attributes->Size = 12 first
BOOLEAN HidD_GetPreparsedData(HANDLE HidDeviceObject, PHIDP_PREPARSED_DATA *PreparsedData);
BOOLEAN HidD_FreePreparsedData(PHIDP_PREPARSED_DATA PreparsedData);
NTSTATUS HidP_GetCaps(PHIDP_PREPARSED_DATA PreparsedData, PHIDP_CAPS Capabilities);
BOOLEAN HidD_GetManufacturerString(HANDLE, PVOID Buffer, ULONG BufferLength /*bytes, <= 4093*/);
BOOLEAN HidD_GetProductString     (HANDLE, PVOID Buffer, ULONG BufferLength);
BOOLEAN HidD_GetSerialNumberString(HANDLE, PVOID Buffer, ULONG BufferLength);
NTSTATUS HidP_GetButtonCaps(HIDP_REPORT_TYPE ReportType /*0 Input,1 Output,2 Feature*/, PHIDP_BUTTON_CAPS ButtonCaps,
                            PUSHORT ButtonCapsLength /*in: count, out: count*/, PHIDP_PREPARSED_DATA PreparsedData);
NTSTATUS HidP_GetValueCaps (HIDP_REPORT_TYPE ReportType, PHIDP_VALUE_CAPS ValueCaps, PUSHORT ValueCapsLength, PHIDP_PREPARSED_DATA);
```

**Open (verified):**
`CreateFileW(hidInterfacePath, 0 /*no access*/, FILE_SHARE_READ|FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL)`.
It works for all 14 collections, including keyboard (`...&Col03#...\KBD`) and mice. `GENERIC_READ`
on keyboard and mouse collections fails with **5**, because the system opens them exclusively.
Every HidD_/HidP_ call above works through the 0-access handle, because the underlying
`IOCTL_HID_GET_*` codes are `FILE_ANY_ACCESS`.

**Strings:** the docs say the buffer must be ≤ 4093 bytes, and USB strings are at most 126 wide
characters (https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/hidsdi/nf-hidsdi-hidd_getproductstring).
Verified on USB HID: sizes 126 to 4094 work, **4096 fails with 87**, and I2C HID accepted 4096.
**Use 256 bytes.** A missing serial (iSerialNumber = 0) fails with **87**. The I2C device returned
"9999". The string buffer must be large enough for the whole string plus NUL, otherwise nothing is
returned.

Layouts (natural alignment, identical on x86/x64):

**`HIDD_ATTRIBUTES`** (12 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 4 | Size (= 12) |
| 4 | 2 | VendorID |
| 6 | 2 | ProductID |
| 8 | 2 | VersionNumber |
| 10 | 2 | padding |

**`HIDP_CAPS`** (64 bytes, 32 u16 values):

| Off | Field |
|---|---|
| 0 | Usage |
| 2 | UsagePage |
| 4 | InputReportByteLength |
| 6 | OutputReportByteLength |
| 8 | FeatureReportByteLength |
| 10 | Reserved[17] |
| 44 | NumberLinkCollectionNodes |
| 46 | NumberInputButtonCaps |
| 48 | NumberInputValueCaps |
| 50 | NumberInputDataIndices |
| 52 | NumberOutputButtonCaps |
| 54 | NumberOutputValueCaps |
| 56 | NumberOutputDataIndices |
| 58 | NumberFeatureButtonCaps |
| 60 | NumberFeatureValueCaps |
| 62 | NumberFeatureDataIndices |

**`HIDP_BUTTON_CAPS`** (72 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 2 | UsagePage |
| 2 | 1 | ReportID |
| 3 | 1 | IsAlias |
| 4 | 2 | BitField |
| 6 | 2 | LinkCollection |
| 8 | 2 | LinkUsage |
| 10 | 2 | LinkUsagePage |
| 12 | 1 | IsRange |
| 13 | 1 | IsStringRange |
| 14 | 1 | IsDesignatorRange |
| 15 | 1 | IsAbsolute |
| 16 | 40 | Reserved[10] in SDK 19041. Newer headers and windows-sys: ReportCount u16 @16, Reserved2 u16 @18, Reserved[9] @20 |
| 56 | 16 | union: Range {UsageMin @56, UsageMax @58, StringMin @60, StringMax @62, DesignatorMin @64, DesignatorMax @66, DataIndexMin @68, DataIndexMax @70} / NotRange {Usage @56, StringIndex @60, DesignatorIndex @64, DataIndex @68} |

**`HIDP_VALUE_CAPS`** (72 bytes):

| Off | Size | Field |
|---|---|---|
| 0–15 | | as button caps |
| 16 | 1 | HasNull |
| 17 | 1 | Reserved |
| 18 | 2 | BitSize |
| 20 | 2 | ReportCount |
| 22 | 10 | Reserved2[5] |
| 32 | 4 | UnitsExp |
| 36 | 4 | Units |
| 40 | 4 | LogicalMin (i32) |
| 44 | 4 | LogicalMax (i32) |
| 48 | 4 | PhysicalMin (i32) |
| 52 | 4 | PhysicalMax (i32) |
| 56 | 16 | union as above |

These offsets were verified by the probe's raw-byte parsing (e.g. X/Y/Wheel values with LogMin −127,
LogMax 127, BitSize 8).

**Usage pages and usages** (HID Usage Tables):

| UsagePage | Usage | Meaning |
|---|---|---|
| 0x01 Generic Desktop | 0x01 | Pointer |
| | 0x02 | **Mouse** |
| | 0x04 | Joystick |
| | 0x05 | Gamepad |
| | **0x06** | **Keyboard** |
| | 0x07 | Keypad |
| | 0x08 | Multi-axis controller |
| | 0x0C | Wireless radio controls |
| | 0x80 | System control |
| | 0x30 / 0x31 / 0x38 | X / Y / Wheel (value usages) |
| 0x07 Keyboard/Keypad | | key codes (0xE0–0xE7 modifiers) |
| 0x08 LEDs | | |
| 0x09 Button | | |
| 0x0C Consumer | 0x01 | Consumer Control (media keys) |
| 0x0D Digitizer | 0x02 | Pen |
| | 0x04 | Touch screen |
| | 0x05 | Touch pad |
| | 0x0E | Device configuration |
| 0x0F | | Physical Interface Device (force feedback) |
| 0x20 | | Sensors |
| 0x84 / 0x85 | | Power Device / Battery System |
| 0xF1D0 FIDO Alliance | 0x01 | U2F/CTAPHID authenticator (security key) |
| 0xFF00–0xFFFF | | **Vendor-defined** (observed 0xFF00, 0xFF31, 0xFF82, 0xFF89 on this laptop) |

A BadUSB keystroke injector exposes a top-level collection 0x01/0x06. At the USB level that is an
interface with class 03, subclass 01 (boot) and protocol 01 (keyboard) or 02 (mouse), or subclass
00 with a report descriptor declaring 0x01/0x06.

**Raw report descriptor:** the HID API cannot return it. Preparsed data is an opaque,
undocumented format (https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/preparsed-data).
**For USB HID it can be read without a driver through the hub** (section 3.5, verified, 419 bytes).
For Bluetooth or I2C HID there is no user-mode path. Third-party libraries reconstruct an
approximation from preparsed data.

HID collection to USB device: `HID\...` devnode, `CM_Get_Parent` to the USB interface devnode
(`USB\VID..` or `&MI_nn`), then to the hub child (section 1.3). Multiple `&ColNN` collections share
one parent.

---

## 5. Storage and volumes

windows-sys:

- IOCTL constants and structs are in `windows_sys::Win32::System::Ioctl` (feature
  `Win32_System_Ioctl`). The exception is `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, which is in
  `Win32::Storage::FileSystem`.
- Volume APIs are in `Win32::Storage::FileSystem`.

### 5.1 IOCTLs (access bits from `winioctl.h`, results verified on the NVMe disk)

| IOCTL | Hex | Required access | 0-access handle |
|---|---|---|---|
| `IOCTL_STORAGE_QUERY_PROPERTY` | `0x002D1400` | ANY | **OK** |
| `IOCTL_STORAGE_GET_DEVICE_NUMBER` | `0x002D1080` | ANY | **OK** (disk and volume handles) |
| `IOCTL_STORAGE_GET_HOTPLUG_INFO` | `0x002D0C14` | ANY | **OK** |
| `IOCTL_DISK_GET_DRIVE_GEOMETRY_EX` | `0x000700A0` | ANY | **OK** (DiskSize replaces LENGTH_INFO) |
| `IOCTL_DISK_GET_DRIVE_LAYOUT_EX` | `0x00070050` | ANY | **OK** |
| `IOCTL_DISK_GET_PARTITION_INFO_EX` | `0x00070048` | ANY | not tested |
| `IOCTL_DISK_GET_LENGTH_INFO` | `0x0007405C` | **READ** | **5 ACCESS_DENIED** |
| `IOCTL_STORAGE_READ_CAPACITY` | `0x002D5140` | READ | not usable at 0 access |
| `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` | `0x00560000` | ANY | **OK** |

`CreateFileW(diskOrVolumePath, GENERIC_READ, ...)` failed with **5** for the fixed disk. The docs say
direct disk access needs administrator rights, but `dwDesiredAccess = 0` "can query certain metadata
... without accessing that file or device"
(https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew, sections on
dwDesiredAccess and "Physical Disks and Volumes"). Removable USB disks may grant non-admin read
under the default ACL or policy. Not tested, and not needed.

### 5.2 Layouts (natural alignment)

**`STORAGE_PROPERTY_QUERY`** (input, 12 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 4 | PropertyId (0 `StorageDeviceProperty`, 1 `StorageAdapterProperty`, 2 DeviceId, 3 DeviceUniqueId, 6 AccessAlignment, 7 SeekPenalty, 8 Trim) |
| 4 | 4 | QueryType (0 Standard, 1 Exists) |
| 8 | 4 | AdditionalParameters[1] + pad |

Call it with an 8-byte output first (`STORAGE_DESCRIPTOR_HEADER {Version @0, Size @4}`), then again
with `Size` bytes.

**`STORAGE_DEVICE_DESCRIPTOR`** (header 40 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 4 | Version |
| 4 | 4 | Size |
| 8 | 1 | DeviceType (SCSI peripheral type: 0 disk, 5 CD-ROM, 7 optical) |
| 9 | 1 | DeviceTypeModifier |
| 10 | 1 | RemovableMedia |
| 11 | 1 | CommandQueueing |
| 12 | 4 | VendorIdOffset |
| 16 | 4 | ProductIdOffset |
| 20 | 4 | ProductRevisionOffset |
| 24 | 4 | SerialNumberOffset |
| 28 | 4 | BusType (`STORAGE_BUS_TYPE`) |
| 32 | 4 | RawPropertiesLength |
| 36 | n | RawDeviceProperties |

- Offsets point to **ANSI** NUL-terminated strings inside the returned buffer. Offset 0 means
  absent. Bounds-check against the returned length.
- Values are often space-padded (USBSTOR uses the 8-byte SCSI vendor and 16-byte product fields).
- Verified output: Vendor "NVMe", Product "WD PC SN560 SDDPNQE-1T00-1002", Rev "74104000",
  Serial "E823_8FA6_...", BusType 17.
- `STORAGE_BUS_TYPE` values:

| Value | Bus | Value | Bus |
|---|---|---|---|
| 0 | Unknown | 0x0A | SAS |
| 1 | SCSI | 0x0B | SATA |
| 2 | ATAPI | 0x0C | SD |
| 3 | ATA | 0x0D | MMC |
| 4 | 1394 | 0x0E | Virtual |
| 5 | SSA | 0x0F | FileBackedVirtual |
| 6 | Fibre | 0x10 | Spaces |
| **7** | **USB** | 0x11 | NVMe |
| 8 | RAID | 0x12 | SCM |
| 9 | iSCSI | 0x13 | UFS |

**`STORAGE_ADAPTER_DESCRIPTOR`** (32 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 4 | Version |
| 4 | 4 | Size |
| 8 | 4 | MaximumTransferLength |
| 12 | 4 | MaximumPhysicalPages |
| 16 | 4 | AlignmentMask |
| 20 | 1 | AdapterUsesPio |
| 21 | 1 | AdapterScansDown |
| 22 | 1 | CommandQueueing |
| 23 | 1 | AcceleratedTransfer |
| 24 | 1 | BusType |
| 26 | 2 | BusMajorVersion |
| 28 | 2 | BusMinorVersion |
| 30 | 1 | SrbType |
| 31 | 1 | AddressType |

Verified: BusType 8 (RAID, Intel VMD), version 2.0.

**`STORAGE_DEVICE_NUMBER`** (12 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 4 | DeviceType (7 = FILE_DEVICE_DISK) |
| 4 | 4 | DeviceNumber (N of `\\.\PhysicalDriveN`) |
| 8 | 4 | PartitionNumber (0 for a whole disk, −1/0xFFFFFFFF when not partitionable) |

**`STORAGE_HOTPLUG_INFO`** (8 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 4 | Size |
| 4 | 1 | MediaRemovable |
| 5 | 1 | MediaHotplug |
| 6 | 1 | DeviceHotplug |
| 7 | 1 | WriteCacheEnableOverride |

**`DISK_GEOMETRY_EX`**:

| Off | Size | Field |
|---|---|---|
| 0 | 8 | Cylinders (i64) |
| 8 | 4 | MediaType (11 RemovableMedia, 12 FixedMedia) |
| 12 | 4 | TracksPerCylinder |
| 16 | 4 | SectorsPerTrack |
| 20 | 4 | BytesPerSector |
| 24 | 8 | **DiskSize** (i64) |
| 32 | n | Data[] (DISK_PARTITION_INFO + DISK_DETECTION_INFO) |

Use a 256-byte buffer. Verified ret = 112.

**`DRIVE_LAYOUT_INFORMATION_EX`**:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | PartitionStyle (0 MBR, 1 GPT, 2 RAW) |
| 4 | 4 | PartitionCount |
| 8 | 40 | union: MBR {Signature u32 @8, CheckSum u32 @12} / GPT {DiskId GUID @8, StartingUsableOffset i64 @24, UsableLength i64 @32, MaxPartitionCount u32 @40} |
| **48** | 144·n | PartitionEntry[n] (`PARTITION_INFORMATION_EX`) |

`PARTITION_INFORMATION_EX` (144 bytes):

| Off | Size | Field |
|---|---|---|
| 0 | 4 | PartitionStyle |
| 8 | 8 | StartingOffset |
| 16 | 8 | PartitionLength |
| 24 | 4 | PartitionNumber |
| 28 | 1 | RewritePartition |
| 29 | 1 | IsServicePartition |
| 32 | 112 | union: MBR {PartitionType @32, BootIndicator @33, RecognizedPartition @34, HiddenSectors @36, PartitionId GUID @40} / GPT {PartitionType GUID @32, PartitionId GUID @48, Attributes u64 @64, Name WCHAR[36] @72} |

- Allocate `48 + 144·128` bytes. If you get `ERROR_INSUFFICIENT_BUFFER` (122), grow the buffer.
- MBR layouts always report 4 or more entries. Skip entries with length 0.
- Verified GPT DiskId plus 7 partitions with names.

**`VOLUME_DISK_EXTENTS`**:

| Off | Size | Field |
|---|---|---|
| 0 | 4 | NumberOfDiskExtents |
| 4 | 4 | pad |
| 8 | 24·n | `DISK_EXTENT`: DiskNumber u32 @0, pad, StartingOffset i64 @8, ExtentLength i64 @16 |

If the volume spans more extents than fit, you get `ERROR_MORE_DATA` (234). Grow the buffer.

### 5.3 Volume APIs (`windows_sys::Win32::Storage::FileSystem`)

```c
BOOL  GetVolumeNameForVolumeMountPointW(LPCWSTR lpszVolumeMountPoint /*"E:\" or ifacePath+"\"*/, LPWSTR lpszVolumeName, DWORD cch /*50+*/);
BOOL  GetVolumePathNamesForVolumeNameW(LPCWSTR lpszVolumeName /*"\\?\Volume{..}\"*/, LPWCH lpszVolumePathNames /*multi-sz*/, DWORD cch, PDWORD lpcchReturnLength);
DWORD QueryDosDeviceW(LPCWSTR lpDeviceName /*"E:" or "Volume{guid}"*/, LPWSTR lpTargetPath /*multi-sz*/, DWORD ucchMax);
HANDLE FindFirstVolumeW(LPWSTR lpszVolumeName, DWORD cch);  BOOL FindNextVolumeW(HANDLE, LPWSTR, DWORD);  BOOL FindVolumeClose(HANDLE);
BOOL  GetVolumeInformationW(LPCWSTR lpRootPathName /*"\\?\Volume{..}\" with trailing \ */, LPWSTR lpVolumeNameBuffer, DWORD nVolumeNameSize /*MAX_PATH+1*/,
                            LPDWORD lpVolumeSerialNumber, LPDWORD lpMaximumComponentLength, LPDWORD lpFileSystemFlags, LPWSTR lpFileSystemNameBuffer, DWORD nFileSystemNameSize);
BOOL  GetDiskFreeSpaceExW(LPCWSTR lpDirectoryName, PULARGE_INTEGER lpFreeBytesAvailableToCaller, PULARGE_INTEGER lpTotalNumberOfBytes, PULARGE_INTEGER lpTotalNumberOfFreeBytes);
UINT  GetDriveTypeW(LPCWSTR lpRootPathName);   // 2 REMOVABLE, 3 FIXED
```

Verified outputs:

- `\\?\Volume{b48b...}\` maps to `C:\` and `\Device\HarddiskVolume3`, with disk 0, partition 3.
- `GetVolumeInformationW`: label "OS", NTFS, serial 3CA5-80F1, flags 0x03E72EFF.

Handle formats:

- A volume device handle (for IOCTLs) is the volume name **without** the trailing backslash, e.g.
  `\\?\Volume{guid}` or `\\.\E:`.
- **With** the trailing backslash you open the file system root.

### 5.4 Mapping disk to volumes to drive letters (both verified)

**A. PnP relations.** The disk devnode's `DEVPKEY_Device_RemovalRelations` lists
`STORAGE\Volume\...` instance IDs. For each:

1. `CM_Get_Device_Interface_ListW(GUID_DEVINTERFACE_VOLUME, volumeInstanceId)` gives the volume
   interface path.
2. `GetVolumeNameForVolumeMountPointW(path + L"\\")` gives `\\?\Volume{GUID}\`.
3. `GetVolumePathNamesForVolumeNameW` gives `E:\` and any mount folders.

The log's own VOLUME arrival path
(`\\?\STORAGE#Volume#_??_USBSTOR#...#{53f56307...}#{53f5630d...}`) can go straight to step 2.

**B. Device numbers.**

1. Disk handle (0 access): `IOCTL_STORAGE_GET_DEVICE_NUMBER` gives DeviceNumber N.
2. Enumerate `FindFirstVolumeW`/`FindNextVolumeW`. Open each `\\?\Volume{..}` (no trailing `\`)
   with 0 access.
3. `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`: any extent with DiskNumber == N belongs to the disk. Or
   use `IOCTL_STORAGE_GET_DEVICE_NUMBER` on the volume (gives the disk and partition).

For a USB stick: the USB device gets a `CM_Get_Child` USBSTOR disk devnode (or SCSI for UASP).
`CM_Get_Device_Interface_ListW(GUID_DEVINTERFACE_DISK, diskInstanceId)` then gives the disk path,
and you continue with A or B. Not tested end-to-end here, because no USB stick was present.

### 5.5 Never-touch-the-filesystem rules (HARD RULE)

| Call | Touches the file system? | Verdict |
|---|---|---|
| All CfgMgr32 calls, `CM_Open_DevNode_Key(KEY_READ)` | no (PnP and registry) | safe |
| Hub IOCTLs (section 3) | no FS. **Does talk to the device** (control transfers for strings and the HID report; config, BOS and device descriptors come from the hub cache) | safe (bound with timeouts) |
| `CreateFileW(disk or volume device, 0 access)` + the ANY-access IOCTLs in 5.1 | no: this is a *direct device open* (see below) | safe |
| `GetVolumeNameForVolumeMountPointW`, `GetVolumePathNamesForVolumeNameW`, `QueryDosDeviceW`, `FindFirst/NextVolumeW` | no: mount manager and object manager only | safe |
| `GetVolumeInformationW`, `GetDiskFreeSpaceExW` | **yes, metadata only**: they open the volume *root directory*, which forces a file system mount if none exists, and the FS driver parses the boot sector and metadata. They read no user files | allowed only after Windows has already mounted the volume (it has a drive letter). Optional. Gate behind a setting |
| `GetDriveTypeW` | resolves the path. No file access | safe |
| `FindFirstFileW`, `CreateFileW("E:\...")`, `PathFileExists`, `SHGetFileInfo`, `IShellItem`, thumbnails, reading `autorun.inf` | **yes** | **never** |
| `ShellExecute`/opening Explorer on the drive | yes, and may run AutoPlay or handler UI | **never** |

- Direct device open: when the open has no remaining path and desires no data access
  (`dwDesiredAccess` = 0 or `FILE_READ_ATTRIBUTES` / `SYNCHRONIZE`), the I/O manager opens the
  device object itself without mounting a file system. This is how the kernel `IopParseDevice` is
  generally described. It was not observable on this machine (all volumes were already mounted).
  The documented guarantee is the CreateFile "dwDesiredAccess zero" sentence quoted in 5.1.
- AutoPlay is triggered by the Shell Hardware Detection service on volume arrival, independently
  of goodUSB. None of the calls above trigger it. goodUSB cannot cause it by querying metadata.
- Call `SetThreadErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX)` on worker threads, so
  that no "insert a disk" dialogs appear for empty card readers or optical drives.
  `windows_sys::Win32::System::Diagnostics::Debug::SetThreadErrorMode`, feature
  `Win32_System_Diagnostics_Debug`. Values 0x0001 | 0x8000.
- `GetVolumeInformationW` details: serial = FAT/exFAT boot-sector serial, or the low 32 bits of the
  NTFS serial. Format as `XXXX-XXXX`. Useful flags: `FILE_READ_ONLY_VOLUME` 0x80000,
  `FILE_SUPPORTS_ENCRYPTION` 0x20000, `FILE_VOLUME_IS_COMPRESSED` 0x8000. FS name: "FAT32", "exFAT",
  "NTFS".

---

## 6. Network adapters and COM ports

### 6.1 Network (verified)

- `GetAdaptersAddresses(AF_UNSPEC=0, flags, NULL, buf, &size)`: call once to get `size`
  (`ERROR_BUFFER_OVERFLOW` 111), allocate, call again.
- windows-sys: `windows_sys::Win32::NetworkManagement::IpHelper::GetAdaptersAddresses` and
  `IP_ADAPTER_ADDRESSES_LH`. Features: `Win32_NetworkManagement_IpHelper` +
  `Win32_NetworkManagement_Ndis` + `Win32_Networking_WinSock`.
- `GAA_FLAG_INCLUDE_ALL_INTERFACES` = 0x100 includes adapters that have no IP binding.

Useful fields. Pointer-bearing, so use the windows-sys struct. x64 offsets verified for reference:

| x64 offset | Field |
|---|---|
| 8 | Next |
| 16 | AdapterName (char*, `"{GUID}"` = **NetCfgInstanceId**) |
| 64 | Description (WCHAR*) |
| 72 | FriendlyName (WCHAR*) |
| 80 | PhysicalAddress[8] |
| 88 | PhysicalAddressLength |
| 100 | IfType |
| 104 | OperStatus |
| 224 | Luid |

- IfType: 6 Ethernet, 71 Wi-Fi, 24 loopback, 53 proprietary virtual, 243/244 WWAN.
- OperStatus: 1 Up, 2 Down, 3 Testing, 4 Unknown, 5 Dormant, 6 NotPresent, 7 LowerLayerDown.

Mapping to a devnode (verified for 14 adapters):

1. `CM_Get_Device_ID_ListW("{4d36e972-e325-11ce-bfc1-08002be10318}", CLASS|PRESENT)`.
2. For each devnode, `CM_Open_DevNode_Key(dn, KEY_READ, 0, RegDisposition_OpenExisting, &hk, CM_REGISTRY_SOFTWARE)`
   and read `RegQueryValueExW("NetCfgInstanceId")`, then compare it with AdapterName.
   `RegQueryValueExW` is in `Win32::System::Registry`, feature `Win32_System_Registry`.

Alternative (verified for the Ethernet adapter): read
`HKLM\SYSTEM\CurrentControlSet\Control\Network\{4D36E972-E325-11CE-BFC1-08002BE10318}\{GUID}\Connection\PnPInstanceId`.
Hyper-V vEthernet adapters have no devnode there, which is normal.

For a USB NIC (RNDIS / CDC-ECM / NCM, a classic BadUSB "LAN turtle" vector), walk the USB device's
children to the Net-class devnode, then map. Show MAC, IfType and OperStatus. A new Up adapter with
DHCP is a red flag.

### 6.2 COM ports (verified with Bluetooth COM9/COM10)

- Class `Ports` = `{4d36e978-e325-11ce-bfc1-08002be10318}`, interface `GUID_DEVINTERFACE_COMPORT`
  (verified: 2 interfaces).
- Port name: `CM_Open_DevNode_Key(dn, KEY_READ, 0, RegDisposition_OpenExisting, &hk, CM_REGISTRY_HARDWARE)`.
  This opens `Enum\<id>\Device Parameters` directly. Read `PortName` (REG_SZ, e.g. "COM9").
  `FriendlyName` also contains "(COM9)".
- **Never open the COM port.** Opening a CDC-ACM port toggles DTR/RTS, which some devices treat as
  a trigger.
- USB CDC-ACM (`usbser.sys`) registers `GUID_DEVINTERFACE_COMPORT`. Not tested (no device).

---

## 7. USB ID database (`usb.ids`)

- **License (verified):** the upstream site says the database "can be distributed under the terms
  of either the GNU General Public License (version 2 or later) or of the 3-clause BSD License"
  (https://usb-ids.gowdy.us/, also quoted from http://www.linux-usb.org/usb-ids.html in a FreeBSD
  commit thread). **The file itself has no license header.** Its header has only maintainer and
  version lines (Stephen J. Gowdy, `Version: 2026.11.25`).
- **Size:** about 730 KB of text in the 2026.11.25 version (WebFetch reported 730,631 characters).
  It should compress well, likely to about 25–30% with deflate (estimate, not measured).
- **Format:** `#` comments.
  - `vvvv  Vendor name` (no indent)
  - `\tpppp  Device name` (one tab)
  - `\t\tiiii  Interface name` (two tabs)
  - After the vendors come extra sections:
    - `C cc  class` with `\tss subclass` and `\t\tpp protocol`
    - `AT` audio terminal types
    - `HID` descriptor types
    - `R` HID item types
    - `BIAS`, `PHY`
    - `HUT pp  usage page` with `\tuuu usage`
    - `L` languages (LANGIDs, with dialects)
    - `HCC` HID country codes
    - `VT` video terminal types
  - Separator after the ID: two spaces. Parse line by line, splitting on the first run of
    whitespace after the hex ID.
- **Recommendation:** embed a snapshot, choosing the **BSD-3-Clause** option. Ship its notice and
  attribution in the about box and third-party notices. Embed it at compile time
  (`include_bytes!` of a deflated copy, or a build-time-generated sorted table). Parse lazily into
  `HashMap<u16, Vendor{name, products: HashMap<u16, String>}>` plus the `C` and `HUT` sections, which
  give class/subclass/protocol names and HID usage names. We may not download at build time without
  asking the user. Vendor a snapshot into the repo once, with the user's consent, and add a manual
  refresh script. **Treat names as hints:** a BadUSB device can claim any VID/PID (e.g. Apple's
  `05AC`). The UI should say "claims to be".
- Base class codes (https://www.usb.org/defined-class-codes, verified):

| Class | Usage | Name | Class | Usage | Name |
|---|---|---|---|---|---|
| 00 | Device | use interface descriptors | 0F | Interface | Personal Healthcare |
| 01 | Interface | Audio | 10 | Interface | Audio/Video Devices |
| 02 | Both | Communications & CDC Control | 11 | Device | Billboard |
| 03 | Interface | HID | 12 | Interface | USB Type-C Bridge |
| 05 | Interface | Physical | 13 | Interface | USB Bulk Display Protocol |
| 06 | Interface | Image (still imaging / PTP) | 14 | Interface | MCTP over USB |
| 07 | Interface | Printer | 3C | Interface | I3C |
| 08 | Interface | Mass Storage | DC | Both | Diagnostic Device |
| 09 | Device | Hub | E0 | Interface | Wireless Controller (BT = E0/01/01) |
| 0A | Interface | CDC-Data | EF | Both | Miscellaneous (EF/02/01 = IAD composite) |
| 0B | Interface | Smart Card | FE | Interface | Application Specific (DFU = FE/01, IrDA = FE/02, USBTMC = FE/03) |
| 0D | Interface | Content Security | FF | Both | Vendor Specific |
| 0E | Interface | Video | | | |

Common Mass Storage subclass/protocol values: 06 = SCSI transparent, 50 = Bulk-Only Transport,
62 = UAS. The evidence drive is 08/06/50.

---

## 8. Pitfalls

1. **Malicious descriptors.** Bounds-check every `bLength`, `wTotalLength`, offset and count.
   - Treat `bLength < 2` or overruns as termination and flag them.
   - Check minimum lengths per type before reading fields.
   - Verify `wTotalLength` in the 9-byte read equals the full read and the returned byte count.
     The device can change answers between requests.
   - String descriptors: odd `bLength`, `bLength` > returned, wrong type, embedded NULs, control
     characters, bidi overrides (U+202E), homoglyph vendor names ("Microsoft", "Apple"). Sanitize
     before display and cap at 126 UTF-16 units.
   - `STORAGE_DEVICE_DESCRIPTOR` offsets can point outside the buffer. HID caps counts can be large.
     Allocate from the reported counts, but cap them (e.g. ≤ 1024).
   - Never index USB buffers by struct casting in Rust. Parse slices.
2. **Hostile timing.** A device can NAK control transfers (strings, HID report) for seconds. Use
   OVERLAPPED hub handles with a 1–2 s timeout and `CancelIoEx`, on a worker thread, never the UI or
   hook thread. Run one device query at a time per hub.
3. **Disappearing devices.** Expect these at any step:
   - `CR_NO_SUCH_DEVNODE` (0x0D)
   - `CR_NO_SUCH_DEVICE_INTERFACE` (0x37)
   - `ERROR_FILE_NOT_FOUND` (2)
   - `ERROR_NO_SUCH_DEVICE` (433)
   - `ERROR_DEVICE_NOT_CONNECTED` (1167)
   - `ConnectionStatus = 0`

   Re-validate identity with DRIVERKEY_NAME == `DEVPKEY_Device_Driver` and VID/PID equality, so you
   do not report the next device plugged into the same port. Fall back to phantom-locate properties
   for the report.
4. **When to query.** Query the hub right after `USB_DEVICE` arrival. The data exists already
   (section 1.4).
   - Retry at most 3 times with 100/250/500 ms delays on 31, 433, 1167, or ConnectionStatus 9/10.
   - Read strings immediately: after selective suspend they fail with 31. Fall back to
     `BusReportedDeviceDesc` and the instance-ID serial when `CM_DEVCAP_UNIQUEID` is set.
   - A device whose driver install fails may never enable its device interface, so no interface
     arrival is sent. This is likely, not verified. Keep the shield's device-list diff
     (`CM_Get_Device_ID_List` PRESENT) as a second trigger, and watch `DEVPKEY_Device_ProblemCode`.
5. **32/64-bit and packing.**
   - USB hub structs are Pack = 1, with identical offsets on x86 and x64.
   - Storage, HID and `CM_POWER_DATA` structs use natural alignment and contain no pointers, so
     their offsets are also identical.
   - `IP_ADAPTER_ADDRESSES_LH` contains pointers, so its offsets differ. Use windows-sys.
   - Trailing variable arrays: in windows-sys, `size_of` includes one element (46 instead of 35,
     13 instead of 12). Always compute sizes from the documented header sizes.
6. **Wide vs ANSI.** Use the `W` APIs only. CfgMgr buffer lengths are in **characters**. Property
   buffers are in **bytes**.
   - USB, HID and CfgMgr strings are UTF-16LE.
   - `STORAGE_DEVICE_DESCRIPTOR` strings and `IP_ADAPTER_ADDRESSES.AdapterName` are ANSI bytes.
   - Multi-sz lists end with an empty string. Do not assume a single trailing NUL.
7. **HID string buffer:** ≤ 4093 bytes (4096 fails with 87). Use 256.
8. **Composite devices:** properties of `&MI_nn` functions differ: LocationInfo format, Address is
   not a hub port, and the function's iProduct may be iInterface or iFunction. Always resolve the
   hub child first.
9. **Do not send** `IOCTL_USB_HUB_CYCLE_PORT`, `IOCTL_USB_RESET_HUB`, SET_* requests, or anything
   besides GET_DESCRIPTOR. Do not open COM ports, disks with read access, or volumes' file systems.
10. **USBPcap / filters:** this machine's stacks include `\Driver\USBPcap`. `Device_Stack` and
    `UpperFilters`/`LowerFilters` show such filters, which is worth displaying.

---

## 9. Recommended flow: interface arrival to full device report

```
on DBT_DEVICEARRIVAL(dbcc_classguid, dbcc_name)             // UI/notification thread: just enqueue
worker:
 1. inst = CM_Get_Device_Interface_PropertyW(dbcc_name, DEVPKEY_Device_InstanceId)
    dn   = CM_Locate_DevNodeW(inst, NORMAL)  (fallback PHANTOM for an after-the-fact report)
 2. usbDn = walk CM_Get_Parent until (inst starts "USB\" && !contains "&MI_" && parent has
    GUID_DEVINTERFACE_USB_HUB) (section 1.3). Dedupe: one report per usbDn / ContainerId.
 3. PnP identity: enumerate ALL keys with CM_Get_DevNode_Property_Keys on usbDn, decode
    (section 2.5), and highlight: HardwareIds, CompatibleIds, Service, Class, Driver*, Stack,
    LocationInfo/Paths, Capabilities (UNIQUEID -> serial), BusReportedDeviceDesc,
    First/LastArrival, ContainerId, DevNodeStatus/ProblemCode (CM_Get_DevNode_Status).
 4. Hub: hubPath = CM_Get_Device_Interface_ListW(HUB, parentId)[0]; port = DEVPKEY_Device_Address.
    h = CreateFileW(hubPath, 0, SHARE_RW, OPEN_EXISTING, FILE_FLAG_OVERLAPPED)
    a. CONNECTION_INFORMATION_EX(port) -> status, speed, address, device descriptor, open pipes
    b. DRIVERKEY_NAME(port) == DEVPKEY_Device_Driver ?  else abort hub part (race)
    c. CONNECTION_INFORMATION_EX_V2 -> SS capability; fix speed. HUB_INFORMATION_EX (hub type),
       PORT_CONNECTOR_PROPERTIES (user-connectable, Type-C)
    d. Config descriptor (9, then wTotalLength) -> parse (section 3.6): interfaces, alt settings,
       endpoints, IADs, HID, class-specific, SS companions
    e. Strings: LANGIDs; iManufacturer/iProduct/iSerialNumber; iConfiguration, iInterface,
       iFunction (cap at ~32 distinct indexes). On 31, fall back to cached properties
    f. BOS if bcdUSB > 0x0200; MS OS string 0xEE (optional)
    g. For each HID interface: report descriptor (0x22, wIndex=bInterfaceNumber) -> hex + decoder
 5. Children (CM_Get_Child/Sibling, recursively, including &MI_ functions) by class:
    - HIDClass: each HID\...&COLnn: open its GUID_DEVINTERFACE_HID path with 0 access ->
      attributes, caps, button/value caps, strings (256-byte buffer). Mark keyboard/mouse TLCs.
    - DiskDrive (USBSTOR/SCSI): disk iface, open with 0 access -> STORAGE_QUERY_PROPERTY
      (device + adapter), DEVICE_NUMBER, HOTPLUG, GEOMETRY_EX, DRIVE_LAYOUT_EX. Volumes via
      RemovalRelations or device-number matching -> \\?\Volume{..}, letters, \Device\HarddiskVolumeN.
      Optional (setting, already-mounted only): GetVolumeInformationW / GetDiskFreeSpaceExW
    - Net: NetCfgInstanceId -> GetAdaptersAddresses entry (MAC, IfType, OperStatus, IPs)
    - Ports: PortName from the hardware key
    - Image/WPD/Camera/Audio: PnP properties only
 6. Decorate: usb.ids vendor/product/class names ("claims to be"), usage-page names, CM_PROB text.
 7. Cache the report keyed by instance ID (strings may become unreadable later).
```

---

## 10. Tested code (C# probe, trimmed). This is the verified reference

The full file is
`C:\Users\Aaryan\AppData\Local\Temp\claude\s\837875009687\scratchpad\usbprobe\Probe.cs`. Build:
`csc /nologo /langversion:9 /platform:x64 /r:System.dll /out:usbprobe.exe Probe.cs`. Run:
`usbprobe.exe [usb|hid|storage|net|errors|hub0|dump <instanceId>]`. All buffers are parsed as raw
bytes at the offsets documented above, which carries over directly to Rust.

```csharp
// --- CfgMgr32 (two-call pattern; interface list retries on CR_BUFFER_SMALL) ---
[DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern uint CM_Get_Device_ID_List_SizeW(out uint len, string filter, uint flags);
[DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern uint CM_Get_Device_ID_ListW(string filter, [Out] char[] buf, uint len, uint flags);
[DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern uint CM_Locate_DevNodeW(out uint dn, string id, uint flags);
[DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern uint CM_Get_DevNode_PropertyW(uint dn, ref DEVPROPKEY k, out uint type, [Out] byte[] buf, ref uint size, uint flags);
[DllImport("cfgmgr32.dll")] static extern uint CM_Get_DevNode_Property_Keys(uint dn, [Out] DEVPROPKEY[] keys, ref uint count, uint flags);
[DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern uint CM_Get_Device_Interface_List_SizeW(out uint len, ref Guid g, string devId, uint f);
[DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern uint CM_Get_Device_Interface_ListW(ref Guid g, string devId, [Out] char[] buf, uint len, uint f);
[DllImport("cfgmgr32.dll", CharSet=CharSet.Unicode)] static extern uint CM_Get_Device_Interface_PropertyW(string iface, ref DEVPROPKEY k, out uint type, [Out] byte[] buf, ref uint size, uint flags);
[StructLayout(LayoutKind.Sequential)] struct DEVPROPKEY { public Guid fmtid; public uint pid; }   // 20 bytes

static List<string> DeviceIdList(string filter, uint flags) {            // ("USB", 0x101) = present USB devices
    uint len; if (CM_Get_Device_ID_List_SizeW(out len, filter, flags) != 0) return new List<string>();
    var buf = new char[len]; return CM_Get_Device_ID_ListW(filter, buf, len, flags) == 0 ? MultiSz(buf) : new List<string>();
}
static List<string> InterfaceList(Guid g, string devId) {               // devId null = all present
    for (int tries = 0; tries < 5; tries++) {
        uint len; if (CM_Get_Device_Interface_List_SizeW(out len, ref g, devId, 0) != 0) break;
        var buf = new char[len]; uint cr = CM_Get_Device_Interface_ListW(ref g, devId, buf, len, 0);
        if (cr == 0x1A /*CR_BUFFER_SMALL*/) continue;
        return cr == 0 ? MultiSz(buf) : new List<string>();
    }
    return new List<string>();
}
static byte[] Prop(uint dn, DEVPROPKEY k, out uint type) {
    uint size = 0; uint cr = CM_Get_DevNode_PropertyW(dn, ref k, out type, null, ref size, 0);
    if (cr != 0x1A) return null;                                           // 0x25 = CR_NO_SUCH_VALUE
    var buf = new byte[size]; return CM_Get_DevNode_PropertyW(dn, ref k, out type, buf, ref size, 0) == 0 ? buf : null;
}
// enumerate everything:
uint count = 0; CM_Get_DevNode_Property_Keys(dn, null, ref count, 0);   // -> CR_BUFFER_SMALL + count
var keys = new DEVPROPKEY[count]; CM_Get_DevNode_Property_Keys(dn, keys, ref count, 0);

// --- hub + port for a hub-child devnode ---
uint pdn; CM_Get_Parent(out pdn, dn, 0);
string hubPath = InterfaceList(GUID_DEVINTERFACE_USB_HUB, DevId(pdn))[0];
uint port = BitConverter.ToUInt32(Prop(dn, DEVPKEY_Device_Address /*A,30*/, out _), 0);
var hub = CreateFileW(hubPath, 0 /*or GENERIC_WRITE like USBView*/, FILE_SHARE_READ|FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);

// --- IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX (0x220448) ---
var ci = new byte[35 + 11 * 32];
BitConverter.GetBytes(port).CopyTo(ci, 0);
DeviceIoControl(hub, 0x220448, ci, ci.Length, ci, ci.Length, out int ret, IntPtr.Zero);
ushort vid = BitConverter.ToUInt16(ci, 4 + 8), pid = BitConverter.ToUInt16(ci, 4 + 10), bcdUSB = BitConverter.ToUInt16(ci, 4 + 2);
byte iMan = ci[4 + 14], iProd = ci[4 + 15], iSer = ci[4 + 16];
byte speed = ci[23]; bool isHub = ci[24] != 0; ushort addr = BitConverter.ToUInt16(ci, 25);
uint nPipes = BitConverter.ToUInt32(ci, 27), status = BitConverter.ToUInt32(ci, 31);
for (int p = 0; p < nPipes && 35 + p * 11 + 11 <= ret; p++) { int o = 35 + p * 11; /* ep=ci[o+2] attr=ci[o+3] mps=u16@o+4 interval=ci[o+6] */ }

// --- IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION (0x220410) ---
static byte[] GetDescriptor(SafeFileHandle hub, uint port, byte type, byte index, ushort wIndex, ushort len, out int err, byte bmRequest = 0x80) {
    var buf = new byte[12 + len];
    BitConverter.GetBytes(port).CopyTo(buf, 0);                          // ConnectionIndex @0
    buf[4] = bmRequest; buf[5] = 0x06;                                   // bmRequest @4, bRequest=GET_DESCRIPTOR @5
    BitConverter.GetBytes((ushort)((type << 8) | index)).CopyTo(buf, 6); // wValue @6
    BitConverter.GetBytes(wIndex).CopyTo(buf, 8);                        // wIndex @8 (LANGID / interface)
    BitConverter.GetBytes(len).CopyTo(buf, 10);                          // wLength @10
    if (!DeviceIoControl(hub, 0x220410, buf, buf.Length, buf, buf.Length, out int ret, IntPtr.Zero)) { err = Marshal.GetLastWin32Error(); return null; }
    err = 0; if (ret < 12) return null;
    var data = new byte[ret - 12]; Array.Copy(buf, 12, data, 0, data.Length); return data;
}
var c9  = GetDescriptor(hub, port, 2, 0, 0, 9, out err);                              // config header
var cfg = GetDescriptor(hub, port, 2, 0, 0, BitConverter.ToUInt16(c9, 2), out err);   // full config
var langs = GetDescriptor(hub, port, 3, 0, 0, 255, out err);                          // LANGIDs @2..bLength
var s = GetDescriptor(hub, port, 3, iSer, 0x0409, 255, out err);                      // serial string
string serial = (s != null && s.Length >= 2 && s[1] == 3 && s[0] >= 2 && s[0] <= s.Length)
                ? Encoding.Unicode.GetString(s, 2, (s[0] - 2) & ~1) : null;
var report = GetDescriptor(hub, port, 0x22, 0, hidInterfaceNumber, hidReportLen, out err, 0x81); // HID report desc

// --- DRIVERKEY_NAME (0x220420), two-pass, identity check ---
var dk = new byte[10]; BitConverter.GetBytes(port).CopyTo(dk, 0);
DeviceIoControl(hub, 0x220420, dk, 10, dk, 10, out ret, IntPtr.Zero);
uint need = BitConverter.ToUInt32(dk, 4); var dk2 = new byte[need]; BitConverter.GetBytes(port).CopyTo(dk2, 0);
DeviceIoControl(hub, 0x220420, dk2, dk2.Length, dk2, dk2.Length, out ret, IntPtr.Zero);
bool samePort = Encoding.Unicode.GetString(dk2, 8, ret - 8).TrimEnd('\0') == PropStr(dn, DEVPKEY_Device_Driver);

// --- HID (0 access) ---
var h = CreateFileW(hidPath, 0, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
var a = new HIDD_ATTRIBUTES { Size = 12 }; HidD_GetAttributes(h, ref a);
HidD_GetPreparsedData(h, out IntPtr pp); HidP_GetCaps(pp, out HIDP_CAPS caps);   // returns 0x00110000
var sb = new byte[256]; HidD_GetProductString(h, sb, 256);                        // NOT 4096 (-> 87)
ushort n = caps.NumberInputButtonCaps; var bc = new byte[72 * n]; HidP_GetButtonCaps(0, bc, ref n, pp);
HidD_FreePreparsedData(pp);

// --- Storage (0 access) ---
var q = new byte[12];                                  // PropertyId=0 StorageDeviceProperty, QueryType=0
var hdr = new byte[8]; DeviceIoControl(disk, 0x2D1400, q, 12, hdr, 8, out ret, IntPtr.Zero);
var d = new byte[BitConverter.ToUInt32(hdr, 4)]; DeviceIoControl(disk, 0x2D1400, q, 12, d, d.Length, out ret, IntPtr.Zero);
// vendor/product/rev/serial = ANSI at u32 offsets @12/@16/@20/@24 (0 = absent, check < ret); BusType u32 @28; Removable d[10]
var dnb = new byte[12]; DeviceIoControl(disk, 0x2D1080, null, 0, dnb, 12, out ret, IntPtr.Zero);   // disk number @4
var lay = new byte[48 + 144 * 128]; DeviceIoControl(disk, 0x70050, null, 0, lay, lay.Length, out ret, IntPtr.Zero);
// style u32 @0 (0 MBR sig @8 / 1 GPT DiskId @8), count @4, entries @48 stride 144

// --- Volume interface -> volume name -> letters ---
var vn = new StringBuilder(260); GetVolumeNameForVolumeMountPointW(volumeIfacePath + "\\", vn, 260); // \\?\Volume{..}\
var pn = new char[1024]; GetVolumePathNamesForVolumeNameW(vn.ToString(), pn, 1024, out int pret);
var vh = CreateFileW(vn.ToString().TrimEnd('\\'), 0, FILE_SHARE_READ | FILE_SHARE_WRITE, IntPtr.Zero, OPEN_EXISTING, 0, IntPtr.Zero);
var ext = new byte[8 + 24 * 8]; DeviceIoControl(vh, 0x560000, null, 0, ext, ext.Length, out ret, IntPtr.Zero); // disk @8+24i

// --- COM PortName / Net NetCfgInstanceId ---
CM_Open_DevNode_Key(dn, 0x20019 /*KEY_READ*/, 0, 1 /*OpenExisting*/, out IntPtr hk, 0 /*HARDWARE*/);  // RegQueryValueExW "PortName"
CM_Open_DevNode_Key(dn, 0x20019, 0, 1, out hk, 1 /*SOFTWARE*/);                                       // RegQueryValueExW "NetCfgInstanceId"
```

### 10.1 Rust version of the core call (windows-sys 0.61.2, **compiled and run non-admin**)

A scratch crate at `C:\Users\Aaryan\AppData\Local\Temp\claude\s\837875009687\scratchpad\rustcheck\`
ports the hub flow to Rust. It runs CfgMgr list, then locate, parent, hub interface,
`DEVPKEY_Device_Address`, 0-access hub open, `CONNECTION_INFORMATION_EX`, then config (9, then
full) and iProduct. Built with `cargo run --offline --target x86_64-pc-windows-msvc`. The default
`x86_64-pc-windows-gnu` toolchain here fails with "dlltool.exe not found". The repo's
`.cargo/config.toml` already selects msvc.

Results:

- Keyboard: port 3, VID 0B05 / PID 19B6, cfg 34 bytes, iProduct "N-KEY Device".
- BT: port 14, cfg 200 bytes.
- Webcam: port 8, cfg 669 bytes, iProduct `Err(31)` (suspended).
- `size_of`: `USB_NODE_CONNECTION_INFORMATION_EX` = 46, `USB_DESCRIPTOR_REQUEST` = 13,
  `DEVPROPKEY` = 20.

Core function:

```rust
// Cargo: windows-sys = { version = "0.61", features = ["Win32_Foundation","Win32_Security",
//   "Win32_Storage_FileSystem","Win32_System_IO","Win32_System_Ioctl","Win32_Devices_Usb",
//   "Win32_Devices_DeviceAndDriverInstallation","Win32_Devices_Properties","Win32_Devices_HumanInterfaceDevice",
//   "Win32_System_Registry","Win32_System_Power","Win32_System_Diagnostics_Debug",
//   "Win32_NetworkManagement_IpHelper","Win32_NetworkManagement_Ndis","Win32_Networking_WinSock"] }
use windows_sys::Win32::{Foundation::{GetLastError, HANDLE}, System::IO::DeviceIoControl,
    Devices::Usb::IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION};

fn get_descriptor(hub: HANDLE, port: u32, dtype: u8, index: u8, windex: u16, len: u16) -> Result<Vec<u8>, u32> {
    let mut buf = vec![0u8; 12 + len as usize];
    buf[0..4].copy_from_slice(&port.to_le_bytes());
    buf[4] = 0x80; buf[5] = 0x06;
    buf[6..8].copy_from_slice(&(((dtype as u16) << 8) | index as u16).to_le_bytes());
    buf[8..10].copy_from_slice(&windex.to_le_bytes());
    buf[10..12].copy_from_slice(&len.to_le_bytes());
    let mut ret = 0u32;
    let ok = unsafe { DeviceIoControl(hub, IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION,
        buf.as_ptr().cast(), buf.len() as u32, buf.as_mut_ptr().cast(), buf.len() as u32, &mut ret, core::ptr::null_mut()) };
    if ok == 0 { return Err(unsafe { GetLastError() }); }
    if ret < 12 { return Err(u32::MAX); }
    buf.truncate(ret as usize);
    Ok(buf.split_off(12))
}
```

Type notes:

- `HANDLE` is `*mut c_void` in 0.59 and later.
- `BOOL` is `i32`: in 0.59 it is `Win32::Foundation::BOOL`, in 0.61 `windows_sys::core::BOOL`.
- `CreateFileW(PCWSTR, u32, FILE_SHARE_MODE, *const SECURITY_ATTRIBUTES, FILE_CREATION_DISPOSITION, FILE_FLAGS_AND_ATTRIBUTES, HANDLE)`
  returns `INVALID_HANDLE_VALUE` (−1) on failure.

### 10.2 Missing from windows-sys (hand-define or parse bytes)

| Item | Status |
|---|---|
| USB HID class descriptor (0x21) | missing. Layout in 3.6 |
| `USB_NODE_CONNECTION_INFORMATION_EX`, `USB_DESCRIPTOR_REQUEST`, `*_NAME` | present, but `size_of` includes one array element (46 / 13 / 10 / 6). Use header sizes 35 / 12 / 8 / 4 when computing lengths |
| Everything else used here | present: all IOCTL constants in 3.3/5.1, `GUID_DEVINTERFACE_*`, `DEVPKEY_*`, `HIDP_*`, `STORAGE_*`, `DISK_*`, `DRIVE_LAYOUT_*`, `VOLUME_DISK_EXTENTS`, `CM_POWER_DATA` (`Win32::System::Power`), `IP_ADAPTER_ADDRESSES_LH` |

---

## 11. Probe outputs worth keeping (excerpt)

```
--- USB\VID_0B05&PID_19B6\5&274d72c6&0&3   (port 3 on \\?\USB#ROOT_HUB30#4&32051b5f&0&0#{f18a0e88-...})
  DeviceDesc="USB Input Device" Service="HidUsb" BusReportedDeviceDesc="N-KEY Device" Address=3 LocationInfo="Port_#0003.Hub_#0001"
  Stack=[\Driver\HidUsb | \Driver\USBPcap | \Driver\ACPI | \Driver\USBHUB3]   PowerData: D0
  NODE_INFORMATION ret=76 bNumberOfPorts=26 ; HUB_INFORMATION_EX ret=77 HubType=1 HighestPortNumber=26
  CONNECTION_INFORMATION_EX ret=46: status=DeviceConnected speed=Full isHub=0 addr=2 curConfig=1 openPipes=1
    DEVICE desc: bcdUSB=0200 class=00/00/00 VID=0B05 PID=19B6 bcdDevice=0206 iMan=1 iProd=2 iSer=0
  CONNECTION_INFORMATION_EX_V2 SupportedUsbProtocols=0x3 Flags=0x0
  DRIVERKEY_NAME ActualLength=98 "{745a17a0-...}\0011" matches DEVPKEY_Device_Driver: True
  CONFIG wTotalLength=34: INTERFACE #0 class=03 sub=01 proto=01 / HID bcdHID=0110 type0=0x22 len0=419 / ENDPOINT 0x81 IN Interrupt 64 bInterval=4
  STRING[0] LANGIDs 0x0409 ; iManufacturer="ASUSTek Computer Inc." ; iProduct="N-KEY Device" ; STRING[0xEE]="MSFT100"+vendor code
  HID report descriptor via hub (0x22, wIndex=0): ok len=419  06 89 FF 09 10 A1 01 85 A5 ...
--- USB\VID_322E&PID_2122\5&274d72c6&0&8 (UVC composite, D3)
  CONFIG(full) 669 bytes OK (IAD + UVC CS_INTERFACE parsed) ; BOS OK (MS OS 2.0 platform cap)
  STRING[0] / iManufacturer / iProduct -> failed 31 (also after 500 ms retry)
--- empty port 1: CONNECTION_INFORMATION_EX ok ret=35 status=0 ; GET_DESCRIPTOR -> 433 ; DRIVERKEY_NAME -> 87 ; port 0 / 27 -> 87
```

---

## 12. Sources

- USBView source: https://github.com/microsoft/Windows-driver-samples/tree/main/usb/usbview.
  `enum.c`: `EnumerateHostControllers`/`EnumerateHub` CreateFile flags, `GetConfigDescriptor`,
  `GetStringDescriptor(s)`, `GetBOSDescriptor`, `EnumerateHubPorts` (V2 speed fix,
  `NUM_STRING_DESC_TO_GET`). `display.c`: `DisplayConfigDesc`, `GetNextDescriptor`,
  `ValidateDescAddress`.
- IOCTL_USB_GET_DESCRIPTOR_FROM_NODE_CONNECTION: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usbioctl/ni-usbioctl-ioctl_usb_get_descriptor_from_node_connection
- USB_DESCRIPTOR_REQUEST: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usbioctl/ns-usbioctl-_usb_descriptor_request
- IOCTL_USB_GET_NODE_CONNECTION_INFORMATION_EX(_V2), DRIVERKEY_NAME, ROOT_HUB_NAME,
  PORT_CONNECTOR_PROPERTIES, HUB_INFORMATION_EX: https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/usbioctl/
- CM_Get_Device_Interface_ListW (CR_BUFFER_SMALL retry loop): https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_get_device_interface_listw
- CM_Get_DevNode_PropertyW: https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_get_devnode_propertyw
- CM_Get_DevNode_Property_Keys: https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_get_devnode_property_keys
- CM_Get_Device_ID_ListW: https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_get_device_id_listw
- CM_Get_DevNode_Status: https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_get_devnode_status
- CM_Open_DevNode_Key: https://learn.microsoft.com/en-us/windows/win32/api/cfgmgr32/nf-cfgmgr32-cm_open_devnode_key
- DEVPKEY_Device_Address: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/devpkey-device-address
- Device Manager error codes: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/device-manager-error-messages
- Standard USB identifiers: https://learn.microsoft.com/en-us/windows-hardware/drivers/install/standard-usb-identifiers
- Microsoft OS descriptors (string index 0xEE): https://learn.microsoft.com/en-us/windows-hardware/drivers/usbcon/microsoft-defined-usb-descriptors
- HidD_GetProductString (≤4093 bytes, 126 chars): https://learn.microsoft.com/en-us/windows-hardware/drivers/ddi/hidsdi/nf-hidsdi-hidd_getproductstring
- HID preparsed data: https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/preparsed-data
- Opening HID collections: https://learn.microsoft.com/en-us/windows-hardware/drivers/hid/opening-hid-collections
- CreateFileW (dwDesiredAccess = 0; physical disks and volumes; trailing backslash): https://learn.microsoft.com/en-us/windows/win32/api/fileapi/nf-fileapi-createfilew
- IOCTL_DISK_GET_LENGTH_INFO: https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_disk_get_length_info
- IOCTL_STORAGE_QUERY_PROPERTY: https://learn.microsoft.com/en-us/windows/win32/api/winioctl/ni-winioctl-ioctl_storage_query_property
- GetAdaptersAddresses: https://learn.microsoft.com/en-us/windows/win32/api/iphlpapi/nf-iphlpapi-getadaptersaddresses
- usb.ids license statement: https://usb-ids.gowdy.us/ and http://www.linux-usb.org/usb-ids.html.
  FreeBSD quote: https://lists.freebsd.org/archives/dev-commits-src-all/2024-February/038343.html
- usb.ids file: http://www.linux-usb.org/usb.ids (mirror read via https://usb-ids.gowdy.us/usb.ids,
  version 2026.11.25)
- USB-IF Defined Class Codes: https://www.usb.org/defined-class-codes
- Local headers (Windows SDK 10.0.19041): `usbioctl.h`, `usbspec.h`, `devpkey.h`,
  `devpropdef.h`, `cfg.h`, `cfgmgr32.h`, `hidpi.h`, `winioctl.h`, `wdmguid.h`. Local crates:
  `windows-sys` 0.59.0 / 0.61.2 (module paths, feature names, `repr(packed(1))`).
