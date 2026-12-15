//! nsbu-agent: runs as root inside the disposable sandbox VM, attaches the host's untrusted
//! USB device over USB/IP, and reports everything it does to the host over COM2 (/dev/ttyS1)
//! as `NSBU\t<KIND>\t<fields>` lines. See proto.rs for the line format.
//!
//! The pure parsing modules build and test on any host (`cargo test --target
//! x86_64-pc-windows-msvc`); everything that touches the kernel is Linux-only.

#![cfg_attr(not(target_os = "linux"), allow(dead_code))]

#[path = "../../../src/gate/diskfs.rs"]
#[allow(dead_code)]
mod diskfs;

mod input;
mod kmsg;
mod net;
mod proto;
mod storage;
mod sysfs;
mod tty;
mod usbdev;
mod usbip;
mod usbmon;
mod vhci;

#[cfg(target_os = "linux")]
mod agent;
#[cfg(target_os = "linux")]
mod attach;
#[cfg(target_os = "linux")]
mod capture;
#[cfg(target_os = "linux")]
mod hotplug;
#[cfg(target_os = "linux")]
mod sys;

#[cfg(target_os = "linux")]
fn main() {
    std::process::exit(agent::run(std::env::args().collect()));
}

#[cfg(not(target_os = "linux"))]
fn main() {
    eprintln!("nsbu-agent runs inside the sandbox VM; build it for x86_64-unknown-linux-musl");
    std::process::exit(1);
}
