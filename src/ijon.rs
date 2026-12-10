//! IJON feedback for AFL++ forkserver children only.

use std::{
    cell::{Cell, RefCell},
    io::{self, Read, Write},
};

pub(crate) const MAP_SIZE_IJON_MAP: usize = 65536;
pub(crate) const MAP_SIZE_IJON_ENTRIES: usize = 512;
pub(crate) const MAP_SIZE_IJON_BYTES: usize = MAP_SIZE_IJON_ENTRIES * size_of::<u64>();
pub(crate) const FS_OPT_IJON: u32 = 0x04000000;

#[derive(Default)]
struct Ijon {
    map: *mut u8,
    coverage_size: usize,
    state: u32,
}

impl Ijon {
    fn max(&mut self, address: u32, value: u64) {
        if !feedback_enabled() || self.map.is_null() {
            return;
        }
        let slot = (u64::from(address).wrapping_mul(0x9e3779b97f4a7c15)
            % MAP_SIZE_IJON_ENTRIES as u64) as usize;
        unsafe {
            let location = self
                .map
                .add(self.coverage_size + MAP_SIZE_IJON_MAP)
                .cast::<u64>()
                .add(slot);
            let previous = location.read_unaligned();
            location.write_unaligned(previous.max(value));
        }
    }

    fn feedback(&mut self, address: u32, value: u32, increment: bool) {
        if !feedback_enabled() || self.map.is_null() {
            return;
        }
        let slot = (address ^ value) as usize % MAP_SIZE_IJON_MAP;
        unsafe {
            let location = self.map.add(self.coverage_size + slot);
            *location = if increment {
                (*location).wrapping_add(1)
            } else {
                1
            };
        }
    }
}

thread_local! {
    static FEEDBACK_ENABLED: Cell<bool> = const { Cell::new(true) };
    static IJON: RefCell<Ijon> = RefCell::new(Ijon::default());
}

pub(crate) fn feedback_enabled() -> bool {
    FEEDBACK_ENABLED.with(Cell::get)
}

/// Enable or disable all AFL feedback without clearing recorded feedback.
#[unsafe(no_mangle)]
pub extern "C" fn uc_afl_ijon_toggle(enabled: bool) {
    FEEDBACK_ENABLED.with(|feedback| feedback.set(enabled));
}

pub(crate) fn requested() -> bool {
    std::env::var_os("UNICORN_AFL_IJON").is_some()
        && std::env::var_os("AFL_NO_IJON").is_none()
}

pub(crate) fn total_map_size(coverage_size: u32) -> Option<u32> {
    coverage_size.checked_add((MAP_SIZE_IJON_MAP + MAP_SIZE_IJON_BYTES) as u32)
}

pub(crate) fn handshake(
    reader: &mut impl Read,
    writer: &mut impl Write,
    map_size: u32,
    shared_input: bool,
    tokens: &[u8],
) -> io::Result<bool> {
    const VERSION: u32 = 0x41464c01;
    if writer.write_all(&VERSION.to_ne_bytes()).is_err() {
        return Ok(false);
    }
    let mut reply = [0u8; 4];
    reader.read_exact(&mut reply)?;
    if u32::from_ne_bytes(reply) != !VERSION {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            "wrong forkserver message from AFL++ tool",
        ));
    }
    let mut options = 1 | FS_OPT_IJON;
    if shared_input {
        options |= 2;
    }
    if !tokens.is_empty() {
        options |= 0x800;
    }
    writer.write_all(&options.to_ne_bytes())?;
    writer.write_all(&map_size.to_ne_bytes())?;
    if !tokens.is_empty() {
        let length = u32::try_from(tokens.len())
            .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "dictionary too large"))?;
        writer.write_all(&length.to_ne_bytes())?;
        writer.write_all(tokens)?;
    }
    writer.write_all(&VERSION.to_ne_bytes())?;
    Ok(true)
}

pub(crate) struct ForkserverBinding;

impl ForkserverBinding {
    pub(crate) unsafe fn new(map: *mut u8, coverage_size: u32) -> Self {
        IJON.with(|runtime| {
            *runtime.borrow_mut() = Ijon {
                map,
                coverage_size: coverage_size as usize,
                state: 0,
            };
        });
        Self
    }
}

impl Drop for ForkserverBinding {
    fn drop(&mut self) {
        IJON.with(|runtime| *runtime.borrow_mut() = Ijon::default());
    }
}

pub(crate) fn state() -> u32 {
    IJON.with(|runtime| runtime.borrow().state)
}

/// Maximize an unsigned value at a stable harness-selected site ID.
/// No effect outside an IJON-enabled AFL++ forkserver child.
#[unsafe(no_mangle)]
pub extern "C" fn uc_afl_ijon_max(address: u32, value: u64) {
    IJON.with(|runtime| runtime.borrow_mut().max(address, value));
}

/// Minimize an unsigned value using AFL++'s inverted maximization encoding.
#[unsafe(no_mangle)]
pub extern "C" fn uc_afl_ijon_min(address: u32, value: u64) {
    uc_afl_ijon_max(address, u64::MAX - value);
}

/// Record a value as a synthetic coverage point.
#[unsafe(no_mangle)]
pub extern "C" fn uc_afl_ijon_set(address: u32, value: u32) {
    IJON.with(|runtime| runtime.borrow_mut().feedback(address, value, false));
}

/// Increment the wrapping hit count of a synthetic coverage point.
#[unsafe(no_mangle)]
pub extern "C" fn uc_afl_ijon_inc(address: u32, value: u32) {
    IJON.with(|runtime| runtime.borrow_mut().feedback(address, value, true));
}

/// XOR a state value into subsequent ordinary edge coverage.
#[unsafe(no_mangle)]
pub extern "C" fn uc_afl_ijon_xor_state(value: u32) {
    IJON.with(|runtime| {
        let mut runtime = runtime.borrow_mut();
        if feedback_enabled() && !runtime.map.is_null() {
            runtime.state = (runtime.state ^ value) % MAP_SIZE_IJON_MAP as u32;
        }
    });
}

/// Reset state without clearing feedback already recorded for the input.
#[unsafe(no_mangle)]
pub extern "C" fn uc_afl_ijon_reset_state() {
    IJON.with(|runtime| runtime.borrow_mut().state = 0);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn feedback_layout_and_extrema() {
        let coverage_size = 64;
        let total_size = total_map_size(coverage_size).unwrap() as usize;
        let mut map = vec![0u8; total_size + 8];
        let mut runtime = Ijon {
            map: map.as_mut_ptr(),
            coverage_size: coverage_size as usize,
            state: 0,
        };
        runtime.feedback(3, 7, false);
        assert_eq!(map[coverage_size as usize + 4], 1);
        runtime.feedback(3, 7, true);
        assert_eq!(map[coverage_size as usize + 4], 2);
        for _ in 0..254 {
            runtime.feedback(3, 7, true);
        }
        assert_eq!(map[coverage_size as usize + 4], 0);
        runtime.max(0, 9);
        runtime.max(0, 3);
        let offset = coverage_size as usize + MAP_SIZE_IJON_MAP;
        assert_eq!(
            u64::from_ne_bytes(map[offset..offset + 8].try_into().unwrap()),
            9
        );
        runtime.max(0, u64::MAX);
        assert_eq!(
            u64::from_ne_bytes(map[offset..offset + 8].try_into().unwrap()),
            u64::MAX
        );
        runtime.max(u32::MAX, 42);
        assert!(map[..coverage_size as usize].iter().all(|value| *value == 0));
        assert!(map[total_size..].iter().all(|value| *value == 0));
    }

    #[test]
    fn binding_lifetime_min_and_state_reset() {
        let mut map = vec![0u8; total_map_size(64).unwrap() as usize];
        {
            let _binding = unsafe { ForkserverBinding::new(map.as_mut_ptr(), 64) };
            uc_afl_ijon_min(0, 10);
            uc_afl_ijon_min(0, 20);
            let offset = 64 + MAP_SIZE_IJON_MAP;
            assert_eq!(
                u64::from_ne_bytes(map[offset..offset + 8].try_into().unwrap()),
                u64::MAX - 10
            );
            uc_afl_ijon_xor_state(0x12345);
            assert_eq!(state(), 0x2345);
            uc_afl_ijon_xor_state(0x12345);
            assert_eq!(state(), 0);
            uc_afl_ijon_xor_state(7);
            uc_afl_ijon_reset_state();
            assert_eq!(state(), 0);
        }
        let previous = map.clone();
        uc_afl_ijon_max(0, u64::MAX);
        uc_afl_ijon_set(0, 1);
        uc_afl_ijon_inc(0, 1);
        uc_afl_ijon_xor_state(8);
        assert_eq!(state(), 0);
        assert_eq!(map, previous);
    }

    #[test]
    fn toggle_disables_and_reenables_ijon_feedback() {
        let mut map = vec![0u8; total_map_size(64).unwrap() as usize];
        let _binding = unsafe { ForkserverBinding::new(map.as_mut_ptr(), 64) };
        uc_afl_ijon_set(0, 1);
        uc_afl_ijon_max(0, 42);
        uc_afl_ijon_xor_state(3);
        assert!(map.iter().any(|value| *value != 0));
        let previous_map = map.clone();
        let previous_state = state();

        uc_afl_ijon_toggle(false);
        uc_afl_ijon_set(0, 2);
        uc_afl_ijon_inc(0, 1);
        uc_afl_ijon_max(0, 100);
        uc_afl_ijon_xor_state(7);
        assert_eq!(map, previous_map);
        assert_eq!(state(), previous_state);

        uc_afl_ijon_toggle(true);
        uc_afl_ijon_inc(0, 1);
        assert_eq!(map[64 + 1], 2);
        uc_afl_ijon_max(0, 100);
        let max_offset = 64 + MAP_SIZE_IJON_MAP;
        assert_eq!(
            u64::from_ne_bytes(map[max_offset..max_offset + 8].try_into().unwrap()),
            100
        );
        uc_afl_ijon_xor_state(4);
        assert_eq!(state(), 7);
        assert!(feedback_enabled());
    }

    #[test]
    fn persistent_execution_reset_clears_state_but_preserves_maxima() {
        let mut map = vec![0u8; total_map_size(64).unwrap() as usize];
        let _binding = unsafe { ForkserverBinding::new(map.as_mut_ptr(), 64) };
        uc_afl_ijon_max(0, 42);
        uc_afl_ijon_xor_state(7);
        let mut data = crate::executor::UnicornFuzzData::default();
        data.clear_prev_loc();
        assert_eq!(state(), 0);
        let offset = 64 + MAP_SIZE_IJON_MAP;
        assert_eq!(
            u64::from_ne_bytes(map[offset..offset + 8].try_into().unwrap()),
            42
        );
    }

    #[test]
    fn map_size_overflow_is_rejected() {
        assert_eq!(total_map_size(65536), Some(135168));
        assert_eq!(total_map_size(u32::MAX), None);
    }

    #[test]
    fn handshake_advertises_ijon_and_complete_map_size() {
        let mut reader = io::Cursor::new((!0x41464c01u32).to_ne_bytes());
        let mut writer = Vec::new();
        assert!(handshake(&mut reader, &mut writer, 135168, true, &[]).unwrap());
        let words: Vec<u32> = writer
            .chunks_exact(4)
            .map(|word| u32::from_ne_bytes(word.try_into().unwrap()))
            .collect();
        assert_eq!(words, [0x41464c01, FS_OPT_IJON | 3, 135168, 0x41464c01]);
    }

    #[test]
    fn handshake_preserves_autodictionary() {
        let mut reader = io::Cursor::new((!0x41464c01u32).to_ne_bytes());
        let mut writer = Vec::new();
        assert!(handshake(&mut reader, &mut writer, 135168, false, &[1, 42]).unwrap());
        assert_eq!(
            u32::from_ne_bytes(writer[4..8].try_into().unwrap()),
            FS_OPT_IJON | 0x801
        );
        assert_eq!(u32::from_ne_bytes(writer[12..16].try_into().unwrap()), 2);
        assert_eq!(&writer[16..18], &[1, 42]);
        assert_eq!(&writer[18..], &0x41464c01u32.to_ne_bytes());
    }

    #[test]
    fn handshake_rejects_invalid_and_truncated_replies() {
        let mut writer = Vec::new();
        let error = handshake(&mut io::Cursor::new([0u8; 4]), &mut writer, 135168, true, &[])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        let error = handshake(&mut io::Cursor::new([0u8; 2]), &mut writer, 135168, true, &[])
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::UnexpectedEof);
    }

    #[test]
    fn handshake_without_fuzzer_does_not_activate_ijon() {
        struct NoFuzzer;
        impl Write for NoFuzzer {
            fn write(&mut self, _bytes: &[u8]) -> io::Result<usize> {
                Err(io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        assert!(!handshake(&mut io::empty(), &mut NoFuzzer, 135168, true, &[]).unwrap());
    }
}