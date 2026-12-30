//! Linux: what the L2 helper keeps of the privileges `pkexec` gives it.

use std::io;

use libc::c_ulong;

/// Capturing and sending raw frames takes this one, promiscuous mode included.
const CAP_NET_RAW: c_ulong = 13;

/// For a process started by `pkexec`: becomes the user who called it, with
/// `CAP_NET_RAW` as the only capability, for good. Anything else keeps running
/// as it is.
///
/// Capabilities belong to a thread, and new threads inherit them. So call this
/// before starting any.
pub fn keep_only_raw_access() -> io::Result<()> {
    let caller = std::env::var("PKEXEC_UID").ok().and_then(|uid| uid.parse::<libc::uid_t>().ok());
    match caller {
        Some(uid) if unsafe { libc::geteuid() } == 0 => become_user(uid),
        _ => Ok(()),
    }
}

fn become_user(uid: libc::uid_t) -> io::Result<()> {
    // `prctl` takes a variable number of arguments, so their size matters.
    const NONE: c_ulong = 0;
    const YES: c_ulong = 1;
    let user = unsafe { libc::getpwuid(uid) };
    if user.is_null() {
        return Err(io::Error::other(format!("no user with the id {uid}")));
    }
    let gid = unsafe { (*user).pw_gid };
    unsafe {
        for capability in (0..64 as c_ulong).filter(|c| *c != CAP_NET_RAW) {
            // Fails for capabilities this kernel doesn't have.
            if libc::prctl(libc::PR_CAPBSET_READ, capability, NONE, NONE, NONE) == 1 {
                check(libc::prctl(libc::PR_CAPBSET_DROP, capability, NONE, NONE, NONE))?;
            }
        }
        // Otherwise the change of user takes all capabilities away.
        check(libc::prctl(libc::PR_SET_KEEPCAPS, YES, NONE, NONE, NONE))?;
        check(libc::initgroups((*user).pw_name, gid))?;
        check(libc::setresgid(gid, gid, gid))?;
        check(libc::setresuid(uid, uid, uid))?;
        set_capabilities(1 << CAP_NET_RAW)?;
        check(libc::prctl(libc::PR_SET_NO_NEW_PRIVS, YES, NONE, NONE, NONE))
    }
}

/// Makes these the effective and permitted capabilities, with none to inherit.
fn set_capabilities(capabilities: u32) -> io::Result<()> {
    #[repr(C)]
    struct Header {
        version: u32,
        pid: i32,
    }
    #[repr(C)]
    struct Data {
        effective: u32,
        permitted: u32,
        inheritable: u32,
    }
    const VERSION_3: u32 = 0x2008_0522;
    let header = Header { version: VERSION_3, pid: 0 };
    let data = [
        Data { effective: capabilities, permitted: capabilities, inheritable: 0 },
        Data { effective: 0, permitted: 0, inheritable: 0 }, // capabilities from 32 on
    ];
    check(unsafe { libc::syscall(libc::SYS_capset, &header, data.as_ptr()) } as i32)
}

fn check(result: i32) -> io::Result<()> {
    if result == 0 { Ok(()) } else { Err(io::Error::last_os_error()) }
}
