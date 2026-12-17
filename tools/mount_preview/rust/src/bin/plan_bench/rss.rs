// SPDX-License-Identifier: Apache-2.0
use std::{
    io,
    process::{Child, ExitStatus},
};

// x86_64/aarch64 LP64 Linux use two timeval (4 longs) and 14 more
// longs in struct rusage. Restrict this boundary to that ABI.
#[cfg(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
))]
pub fn poll(child: &mut Child) -> io::Result<Option<(ExitStatus, Option<u64>)>> {
    use std::os::{
        raw::{c_int, c_long},
        unix::process::ExitStatusExt,
    };

    #[repr(C)]
    struct Usage {
        timeval_words: [c_long; 4],
        max_rss_kib: c_long,
        remaining: [c_long; 13],
    }

    extern "C" {
        fn wait4(pid: c_int, status: *mut c_int, options: c_int, usage: *mut Usage) -> c_int;
    }

    const WNOHANG: c_int = 1;
    let pid = c_int::try_from(child.id()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut status = 0;
    let mut usage = Usage {
        timeval_words: [0; 4],
        max_rss_kib: 0,
        remaining: [0; 13],
    };
    // SAFETY: the PID belongs to our unreaped child, both output pointers
    // are writable with the Linux layout above, and only this caller waits
    // for the child. No Child wait or kill follows a successful reap.
    match unsafe { wait4(pid, &mut status, WNOHANG, &mut usage) } {
        0 => Ok(None),
        reaped if reaped == pid => Ok(Some((
            ExitStatus::from_raw(status),
            u64::try_from(usage.max_rss_kib)
                .ok()
                .filter(|&rss| rss != 0),
        ))),
        _ => {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                Ok(None)
            } else {
                Err(error)
            }
        }
    }
}

#[cfg(not(all(
    target_os = "linux",
    target_pointer_width = "64",
    any(target_arch = "x86_64", target_arch = "aarch64")
)))]
pub fn poll(child: &mut Child) -> io::Result<Option<(ExitStatus, Option<u64>)>> {
    Ok(child.try_wait()?.map(|status| (status, None)))
}
