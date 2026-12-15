//! The few Linux syscalls std doesn't wrap, issued directly (x86_64 ABI: rax = number,
//! rdi, rsi, rdx, r10, r8, r9; the kernel clobbers rcx and r11; -4095..-1 is -errno).

use std::ffi::CString;
use std::io;
use std::os::fd::{FromRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;

const SYS_POLL: usize = 7;
const SYS_RT_SIGACTION: usize = 13;
const SYS_IOCTL: usize = 16;
const SYS_SOCKET: usize = 41;
const SYS_RECVFROM: usize = 45;
const SYS_BIND: usize = 49;
const SYS_SETSOCKOPT: usize = 54;
const SYS_FCNTL: usize = 72;
const SYS_MKNOD: usize = 133;
const SYS_MOUNT: usize = 165;
const SYS_INOTIFY_ADD_WATCH: usize = 254;
const SYS_INOTIFY_INIT1: usize = 294;

const EINTR: i32 = 4;

pub const S_IFCHR: u32 = 0o020000;
pub const S_IFBLK: u32 = 0o060000;
pub const O_NONBLOCK: i32 = 0o4000;
pub const O_NOCTTY: i32 = 0o400;
pub const F_GETFL: usize = 3;
pub const F_SETFL: usize = 4;
pub const SOCK_CLOEXEC: usize = 0o2000000;
pub const IN_CREATE: u32 = 0x100;
pub const IN_ATTRIB: u32 = 0x4;

#[inline]
unsafe fn syscall6(n: usize, a: [usize; 6]) -> isize {
    let ret: isize;
    // SAFETY: the caller passes arguments valid for syscall `n`.
    unsafe {
        core::arch::asm!(
            "syscall",
            inlateout("rax") n as isize => ret,
            in("rdi") a[0],
            in("rsi") a[1],
            in("rdx") a[2],
            in("r10") a[3],
            in("r8") a[4],
            in("r9") a[5],
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}

/// A syscall with errno decoding, retried on EINTR.
unsafe fn sys(n: usize, a: [usize; 6]) -> io::Result<usize> {
    loop {
        // SAFETY: forwarded from the caller.
        let r = unsafe { syscall6(n, a) };
        if (-4095..0).contains(&r) {
            let e = (-r) as i32;
            if e == EINTR {
                continue;
            }
            return Err(io::Error::from_raw_os_error(e));
        }
        return Ok(r as usize);
    }
}

fn cpath(p: &Path) -> io::Result<CString> {
    CString::new(p.as_os_str().as_bytes()).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

fn cstr(s: &str) -> io::Result<CString> {
    CString::new(s).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))
}

/// ioctl with a pointer argument. The pointee must be what `req` expects.
pub unsafe fn ioctl_ptr<T>(fd: RawFd, req: u64, arg: *mut T) -> io::Result<usize> {
    // SAFETY: forwarded from the caller.
    unsafe {
        sys(
            SYS_IOCTL,
            [fd as usize, req as usize, arg as usize, 0, 0, 0],
        )
    }
}

/// ioctl with an integer argument.
pub fn ioctl_int(fd: RawFd, req: u64, arg: usize) -> io::Result<usize> {
    // SAFETY: integer arguments carry no memory.
    unsafe { sys(SYS_IOCTL, [fd as usize, req as usize, arg, 0, 0, 0]) }
}

pub fn mknod(path: &Path, mode: u32, dev: u64) -> io::Result<()> {
    let p = cpath(path)?;
    // SAFETY: p is a NUL-terminated string that outlives the call.
    unsafe {
        sys(
            SYS_MKNOD,
            [p.as_ptr() as usize, mode as usize, dev as usize, 0, 0, 0],
        )
    }
    .map(|_| ())
}

pub fn mount(src: &str, target: &str, fstype: &str, flags: usize) -> io::Result<()> {
    let (s, t, f) = (cstr(src)?, cstr(target)?, cstr(fstype)?);
    // SAFETY: NUL-terminated strings that outlive the call; no data argument.
    unsafe {
        sys(
            SYS_MOUNT,
            [
                s.as_ptr() as usize,
                t.as_ptr() as usize,
                f.as_ptr() as usize,
                flags,
                0,
                0,
            ],
        )
    }
    .map(|_| ())
}

pub fn socket(domain: usize, ty: usize, proto: usize) -> io::Result<OwnedFd> {
    // SAFETY: integer arguments only.
    let fd = unsafe { sys(SYS_SOCKET, [domain, ty | SOCK_CLOEXEC, proto, 0, 0, 0]) }?;
    // SAFETY: the kernel just gave us this descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub fn bind(fd: RawFd, addr: &[u8]) -> io::Result<()> {
    // SAFETY: addr is valid for addr.len() bytes.
    unsafe {
        sys(
            SYS_BIND,
            [fd as usize, addr.as_ptr() as usize, addr.len(), 0, 0, 0],
        )
    }
    .map(|_| ())
}

pub fn setsockopt_int(fd: RawFd, level: usize, name: usize, val: i32) -> io::Result<()> {
    let v = val;
    // SAFETY: &v is valid for 4 bytes during the call.
    unsafe {
        sys(
            SYS_SETSOCKOPT,
            [fd as usize, level, name, &v as *const i32 as usize, 4, 0],
        )
    }
    .map(|_| ())
}

/// recvfrom with a sockaddr buffer; returns (bytes, address length).
pub fn recvfrom(fd: RawFd, buf: &mut [u8], addr: &mut [u8]) -> io::Result<(usize, usize)> {
    let mut alen: u32 = addr.len() as u32;
    // SAFETY: buf and addr are valid for their lengths; alen is a valid u32.
    let n = unsafe {
        sys(
            SYS_RECVFROM,
            [
                fd as usize,
                buf.as_mut_ptr() as usize,
                buf.len(),
                0,
                addr.as_mut_ptr() as usize,
                &mut alen as *mut u32 as usize,
            ],
        )
    }?;
    Ok((n, alen as usize))
}

pub fn fcntl(fd: RawFd, cmd: usize, arg: usize) -> io::Result<usize> {
    // SAFETY: F_GETFL/F_SETFL take integers.
    unsafe { sys(SYS_FCNTL, [fd as usize, cmd, arg, 0, 0, 0]) }
}

pub fn set_blocking(fd: RawFd) -> io::Result<()> {
    let fl = fcntl(fd, F_GETFL, 0)?;
    fcntl(fd, F_SETFL, fl & !(O_NONBLOCK as usize)).map(|_| ())
}

pub fn inotify_init() -> io::Result<OwnedFd> {
    // IN_CLOEXEC | IN_NONBLOCK
    // SAFETY: integer arguments only.
    let fd = unsafe { sys(SYS_INOTIFY_INIT1, [0o2000000 | 0o4000, 0, 0, 0, 0, 0]) }?;
    // SAFETY: the kernel just gave us this descriptor.
    Ok(unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

pub fn inotify_add_watch(fd: RawFd, path: &Path, mask: u32) -> io::Result<()> {
    let p = cpath(path)?;
    // SAFETY: p is a NUL-terminated string that outlives the call.
    unsafe {
        sys(
            SYS_INOTIFY_ADD_WATCH,
            [fd as usize, p.as_ptr() as usize, mask as usize, 0, 0, 0],
        )
    }
    .map(|_| ())
}

/// Waits up to `timeout_ms` for `fd` to become readable.
pub fn poll_in(fd: RawFd, timeout_ms: i32) -> io::Result<bool> {
    // struct pollfd { int fd; short events; short revents; }, POLLIN = 1
    let mut pfd: [i32; 2] = [fd, 1];
    // SAFETY: pfd is one valid struct pollfd for the call.
    let n = unsafe {
        sys(
            SYS_POLL,
            [pfd.as_mut_ptr() as usize, 1, timeout_ms as usize, 0, 0, 0],
        )
    }?;
    Ok(n > 0)
}

/// SIGHUP ignored: a hangup on whatever terminal started us must not end the capture.
pub fn ignore_sighup() {
    // struct kernel_sigaction { handler, flags, restorer, mask }
    let act: [usize; 4] = [1 /* SIG_IGN */, 0, 0, 0];
    // SAFETY: act is a valid kernel_sigaction for the call; no old action requested.
    let _ = unsafe { sys(SYS_RT_SIGACTION, [1, act.as_ptr() as usize, 0, 8, 0, 0]) };
}

/// Creates a device node from a sysfs `dev` attribute if it is missing.
pub fn ensure_node(node: &Path, sys_dev: &Path, block: bool) -> io::Result<()> {
    if node.exists() {
        return Ok(());
    }
    let mm = std::fs::read_to_string(sys_dev)?;
    let (maj, min) = crate::sysfs::parse_majmin(&mm)
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "bad dev attribute"))?;
    if let Some(dir) = node.parent() {
        let _ = std::fs::create_dir_all(dir);
    }
    let mode = if block {
        S_IFBLK | 0o400
    } else {
        S_IFCHR | 0o600
    };
    match mknod(node, mode, crate::sysfs::makedev(maj, min)) {
        Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(()),
        r => r,
    }
}
