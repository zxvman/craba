use std::ffi::CString;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::ffi::OsStrExt;
use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result};

// rtnetlink multicast groups. A change to a link, its IPv4/IPv6 address, or the
// routes and rules in this network namespace wakes the daemon.
const RTMGRP_LINK: u32 = 1;
const RTMGRP_IPV4_IFADDR: u32 = 0x10;
const RTMGRP_IPV4_ROUTE: u32 = 0x40;
const RTMGRP_IPV4_RULE: u32 = 0x80;
const RTMGRP_IPV6_IFADDR: u32 = 0x100;
const RTMGRP_IPV6_ROUTE: u32 = 0x400;

pub struct Watch {
    netlink: Option<OwnedFd>,
    inotify: Option<OwnedFd>,
    dir: CString,
}

impl Watch {
    pub fn open(dir: &Path) -> Result<Self> {
        let dir =
            CString::new(dir.as_os_str().as_bytes()).context("directory path contains NUL")?;
        let netlink = match open_netlink() {
            Ok(fd) => Some(fd),
            Err(err) => {
                eprintln!("craba: netlink watch off: {err:#}");
                None
            }
        };
        let inotify = match open_inotify(&dir) {
            Ok(fd) => Some(fd),
            Err(err) => {
                eprintln!("craba: directory watch off: {err:#}");
                None
            }
        };
        if netlink.is_none() && inotify.is_none() {
            anyhow::bail!("neither netlink nor inotify is available");
        }
        Ok(Self {
            netlink,
            inotify,
            dir,
        })
    }

    pub fn wait(&mut self, timeout: Duration) -> Result<bool> {
        let mut fds = Vec::with_capacity(2);
        if let Some(fd) = &self.netlink {
            fds.push(poll_fd(fd));
        }
        if let Some(fd) = &self.inotify {
            fds.push(poll_fd(fd));
        }
        if fds.is_empty() {
            std::thread::sleep(timeout);
            return Ok(true);
        }
        let ms = i32::try_from(timeout.as_millis()).unwrap_or(i32::MAX);
        let rc = unsafe { libc::poll(fds.as_mut_ptr(), fds.len() as libc::nfds_t, ms) };
        if rc < 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::Interrupted {
                return Ok(false);
            }
            return Err(err).context("poll");
        }
        if rc == 0 {
            return Ok(false);
        }
        if let Some(fd) = &self.netlink {
            drain_netlink(fd.as_raw_fd());
        }
        if let Some(fd) = &self.inotify {
            if drain_inotify(fd.as_raw_fd()) {
                if let Err(err) = add_watch(fd.as_raw_fd(), &self.dir) {
                    eprintln!("craba: directory watch off: {err:#}");
                }
            }
        }
        Ok(true)
    }
}

fn poll_fd(fd: &OwnedFd) -> libc::pollfd {
    libc::pollfd {
        fd: fd.as_raw_fd(),
        events: libc::POLLIN,
        revents: 0,
    }
}

fn open_netlink() -> Result<OwnedFd> {
    let fd = unsafe {
        libc::socket(
            libc::AF_NETLINK,
            libc::SOCK_RAW | libc::SOCK_CLOEXEC | libc::SOCK_NONBLOCK,
            libc::NETLINK_ROUTE,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("netlink socket");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut addr: libc::sockaddr_nl = unsafe { std::mem::zeroed() };
    addr.nl_family = libc::AF_NETLINK as libc::sa_family_t;
    addr.nl_groups = RTMGRP_LINK
        | RTMGRP_IPV4_IFADDR
        | RTMGRP_IPV4_ROUTE
        | RTMGRP_IPV4_RULE
        | RTMGRP_IPV6_IFADDR
        | RTMGRP_IPV6_ROUTE;
    let rc = unsafe {
        libc::bind(
            fd.as_raw_fd(),
            &addr as *const libc::sockaddr_nl as *const libc::sockaddr,
            std::mem::size_of::<libc::sockaddr_nl>() as libc::socklen_t,
        )
    };
    if rc < 0 {
        return Err(io::Error::last_os_error()).context("bind netlink");
    }
    Ok(fd)
}

fn open_inotify(dir: &CString) -> Result<OwnedFd> {
    let fd = unsafe { libc::inotify_init1(libc::IN_NONBLOCK | libc::IN_CLOEXEC) };
    if fd < 0 {
        return Err(io::Error::last_os_error()).context("inotify_init1");
    }
    let fd = unsafe { OwnedFd::from_raw_fd(fd) };
    add_watch(fd.as_raw_fd(), dir)?;
    Ok(fd)
}

fn add_watch(fd: i32, dir: &CString) -> Result<()> {
    let mask = libc::IN_CLOSE_WRITE
        | libc::IN_MOVED_TO
        | libc::IN_MOVED_FROM
        | libc::IN_CREATE
        | libc::IN_DELETE
        | libc::IN_MODIFY
        | libc::IN_DELETE_SELF
        | libc::IN_MOVE_SELF;
    let wd = unsafe { libc::inotify_add_watch(fd, dir.as_ptr(), mask) };
    if wd < 0 {
        return Err(io::Error::last_os_error()).context("inotify_add_watch");
    }
    Ok(())
}

fn drain_netlink(fd: i32) {
    let mut buf = [0u8; 8192];
    loop {
        let n = unsafe { libc::recv(fd, buf.as_mut_ptr().cast(), buf.len(), 0) };
        if n > 0 {
            continue;
        }
        if n < 0 {
            let err = io::Error::last_os_error();
            if err.raw_os_error() == Some(libc::ENOBUFS) {
                return;
            }
        }
        return;
    }
}

/// Returns true when the directory watch itself was dropped and must be added again.
fn drain_inotify(fd: i32) -> bool {
    let mut buf = vec![0u64; 512];
    let mut rearm = false;
    loop {
        let n = unsafe {
            libc::read(
                fd,
                buf.as_mut_ptr().cast(),
                std::mem::size_of_val(buf.as_slice()),
            )
        };
        if n <= 0 {
            return rearm;
        }
        let bytes = unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<u8>(), n as usize) };
        let mut off = 0usize;
        let header = std::mem::size_of::<libc::inotify_event>();
        while off + header <= bytes.len() {
            let ev = unsafe { &*bytes.as_ptr().add(off).cast::<libc::inotify_event>() };
            if ev.mask
                & (libc::IN_Q_OVERFLOW
                    | libc::IN_IGNORED
                    | libc::IN_DELETE_SELF
                    | libc::IN_MOVE_SELF)
                != 0
            {
                rearm = true;
            }
            let step = header + ev.len as usize;
            if step == 0 {
                break;
            }
            off += step;
        }
    }
}
