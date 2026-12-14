//! Attach to the shared maps provided by AFL++.
//!
//! Wherever AFL++ uses POSIX shared memory (notably macOS), it unlinks the name of a map
//! as soon as it is created and lets the target inherit the descriptor instead, with the
//! number of that descriptor passed in `__AFL_*_FD`. LibAFL only understands the SysV ids
//! in `__AFL_*_ID`, so we handle the descriptors here and leave the rest to LibAFL.

use std::{
    fs::File,
    os::fd::{AsRawFd, BorrowedFd, RawFd},
};

use libafl::Error;
use libafl_bolts::shmem::ShMemProvider;
use libafl_targets::{
    EDGES_MAP_PTR, INPUT_LENGTH_PTR, INPUT_PTR,
    cmps::{CMPLOG_MAP_PTR, EXTENDED_CMPLOG_MAP_PTR},
};
use nix::libc;

const SHM_FD_ENV_VAR: &str = "__AFL_SHM_FD";
const SHM_FUZZ_FD_ENV_VAR: &str = "__AFL_SHM_FUZZ_FD";
const CMPLOG_SHM_FD_ENV_VAR: &str = "__AFL_CMPLOG_SHM_FD";

/// Map the whole shared memory object behind `fd`.
///
/// Like LibAFL does for SysV maps, the mapping is leaked on purpose because it has to
/// live as long as the process.
fn map_fd(fd: RawFd) -> Result<*mut u8, Error> {
    // Work on a duplicate, so that the inherited descriptor is left untouched.
    let file = File::from(unsafe { BorrowedFd::borrow_raw(fd) }.try_clone_to_owned()?);
    let size = usize::try_from(file.metadata()?.len())?;
    let map = unsafe {
        libc::mmap(
            std::ptr::null_mut(),
            size,
            libc::PROT_READ | libc::PROT_WRITE,
            libc::MAP_SHARED,
            file.as_raw_fd(),
            0,
        )
    };
    if map == libc::MAP_FAILED {
        return Err(Error::last_os_error(format!(
            "Failed to map the inherited descriptor {fd}"
        )));
    }
    Ok(map.cast())
}

/// Map the descriptor passed in `env_var`, or return `None` if AFL++ didn't pass any.
fn map_inherited(env_var: &str) -> Result<Option<*mut u8>, Error> {
    let Ok(fd) = std::env::var(env_var) else {
        return Ok(None);
    };
    let fd = fd
        .parse::<RawFd>()
        .ok()
        .filter(|fd| *fd >= 0)
        .ok_or_else(|| Error::illegal_argument(format!("Invalid {env_var} value: {fd}")))?;
    map_fd(fd).map(Some)
}

/// Map the testcase and set [`INPUT_LENGTH_PTR`] and [`INPUT_PTR`].
pub(crate) fn map_input(provider: &mut impl ShMemProvider) -> Result<(), Error> {
    let Some(map) = map_inherited(SHM_FUZZ_FD_ENV_VAR)? else {
        return libafl_targets::map_input_shared_memory(provider);
    };
    unsafe {
        INPUT_LENGTH_PTR = map.cast();
        INPUT_PTR = map.add(size_of::<u32>());
    }
    Ok(())
}

/// Map the coverage map and set [`EDGES_MAP_PTR`].
pub(crate) fn map_coverage(provider: &mut impl ShMemProvider) -> Result<(), Error> {
    let Some(map) = map_inherited(SHM_FD_ENV_VAR)? else {
        return libafl_targets::map_shared_memory(provider);
    };
    unsafe {
        EDGES_MAP_PTR = map;
    }
    Ok(())
}

/// Map the cmplog map and set [`CMPLOG_MAP_PTR`] and [`EXTENDED_CMPLOG_MAP_PTR`].
pub(crate) fn map_cmplog(provider: &mut impl ShMemProvider) -> Result<(), Error> {
    let Some(map) = map_inherited(CMPLOG_SHM_FD_ENV_VAR)? else {
        return libafl_targets::map_cmplog_shared_memory(provider);
    };
    unsafe {
        CMPLOG_MAP_PTR = map.cast();
        EXTENDED_CMPLOG_MAP_PTR = map.cast();
    }
    Ok(())
}
