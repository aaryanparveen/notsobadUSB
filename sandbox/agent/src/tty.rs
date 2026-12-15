//! Raw serial line setup: the kernel's struct termios (TCGETS/TCSETS), made like
//! cfmakeraw() at 115200 8N1 with no flow control and no echo.

pub const TCGETS: u64 = 0x5401;
pub const TCSETS: u64 = 0x5402;
pub const TIOCMBIS: u64 = 0x5416;
pub const TIOCM_DTR: i32 = 0x002;
pub const TIOCM_RTS: i32 = 0x004;

/// struct termios as the kernel's TCGETS fills it (NCCS = 19, no speed fields).
#[repr(C)]
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Termios {
    pub iflag: u32,
    pub oflag: u32,
    pub cflag: u32,
    pub lflag: u32,
    pub line: u8,
    pub cc: [u8; 19],
}

// c_iflag
const IGNBRK: u32 = 0o1;
const BRKINT: u32 = 0o2;
const PARMRK: u32 = 0o10;
const INPCK: u32 = 0o20;
const ISTRIP: u32 = 0o40;
const INLCR: u32 = 0o100;
const IGNCR: u32 = 0o200;
const ICRNL: u32 = 0o400;
const IXON: u32 = 0o2000;
const IXANY: u32 = 0o4000;
const IXOFF: u32 = 0o10000;
// c_oflag
const OPOST: u32 = 0o1;
// c_cflag
const CBAUD: u32 = 0o10017;
const B115200: u32 = 0o10002;
const CSIZE: u32 = 0o60;
const CS8: u32 = 0o60;
const CSTOPB: u32 = 0o100;
const CREAD: u32 = 0o200;
const PARENB: u32 = 0o400;
const CLOCAL: u32 = 0o4000;
const CRTSCTS: u32 = 0o20000000000;
// c_lflag
const ISIG: u32 = 0o1;
const ICANON: u32 = 0o2;
const ECHO: u32 = 0o10;
const ECHONL: u32 = 0o100;
const IEXTEN: u32 = 0o100000;
// c_cc
const VTIME: usize = 5;
const VMIN: usize = 6;

/// cfmakeraw + 115200 8N1, receiver on, modem lines ignored, no flow control.
/// `vmin`/`vtime` as in termios(3): (1, 0) blocks for a byte; (0, 2) waits at most 200 ms.
pub fn make_raw(t: &mut Termios, vmin: u8, vtime: u8) {
    t.iflag &=
        !(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON | IXANY | IXOFF | INPCK);
    t.oflag &= !OPOST;
    t.lflag &= !(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t.cflag &= !(CSIZE | PARENB | CSTOPB | CRTSCTS | CBAUD);
    t.cflag |= CS8 | CREAD | CLOCAL | B115200;
    t.cc[VMIN] = vmin;
    t.cc[VTIME] = vtime;
}

#[cfg(target_os = "linux")]
pub fn set_raw(fd: std::os::fd::RawFd, vmin: u8, vtime: u8) -> std::io::Result<()> {
    let mut t = Termios::default();
    // SAFETY: TCGETS/TCSETS read/write exactly one struct termios.
    unsafe { crate::sys::ioctl_ptr(fd, TCGETS, &mut t)? };
    make_raw(&mut t, vmin, vtime);
    unsafe { crate::sys::ioctl_ptr(fd, TCSETS, &mut t)? };
    Ok(())
}

/// Raises DTR and RTS (a CDC ACM device often waits for DTR before it talks).
#[cfg(target_os = "linux")]
pub fn raise_dtr_rts(fd: std::os::fd::RawFd) -> std::io::Result<()> {
    let mut bits: i32 = TIOCM_DTR | TIOCM_RTS;
    // SAFETY: TIOCMBIS reads one int.
    unsafe { crate::sys::ioctl_ptr(fd, TIOCMBIS, &mut bits) }.map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn layout_and_raw_flags() {
        assert_eq!(std::mem::size_of::<Termios>(), 36);
        // A cooked line as the kernel starts it: ICRNL|IXON, OPOST|ONLCR, B9600|CS8|CREAD|HUPCL,
        // ISIG|ICANON|ECHO|ECHOE|ECHOK|ECHOCTL|ECHOKE|IEXTEN.
        let mut t = Termios {
            iflag: 0o2400,
            oflag: 0o5,
            cflag: 0o2275,
            lflag: 0o105073,
            line: 0,
            cc: [
                3, 28, 127, 21, 4, 0, 1, 0, 17, 19, 26, 0, 18, 15, 23, 22, 0, 0, 0,
            ],
        };
        make_raw(&mut t, 1, 0);
        assert_eq!(t.iflag & (ICRNL | IXON), 0);
        assert_eq!(t.oflag & OPOST, 0);
        assert_eq!(t.lflag & (ECHO | ICANON | ISIG | IEXTEN), 0);
        assert_eq!(t.cflag & CBAUD, B115200);
        assert_eq!(t.cflag & CSIZE, CS8);
        assert_eq!(t.cflag & (PARENB | CSTOPB | CRTSCTS), 0);
        assert_ne!(t.cflag & CREAD, 0);
        assert_ne!(t.cflag & CLOCAL, 0);
        assert_eq!((t.cc[VMIN], t.cc[VTIME]), (1, 0));
        // HUPCL survives (harmless), the rest of c_cc is untouched.
        assert_ne!(t.cflag & 0o2000, 0);
        assert_eq!(t.cc[0], 3);
    }
}
