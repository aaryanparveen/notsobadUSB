//! Deep device inspection: everything Windows knows about a USB device, read-only.

pub mod cfg;
pub mod hid;
pub mod ids;
pub mod kind;
pub mod net;
pub mod props;
pub mod report;
pub mod risk;
pub mod storage;
pub mod usb;

pub use report::{DeviceReport, inspect, present_usb_devices};
