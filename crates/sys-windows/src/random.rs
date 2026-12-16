#![cfg(windows)]
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};


/// The most bytes one draw fills.
pub const MAX_DRAW_BYTES: usize = 64;


/// The status of a draw refused for its length: STATUS_INVALID_PARAMETER, never the success status 0.
pub const BAD_LENGTH_STATUS: u32 = 0xC000_000D;


/// Fills `buffer` (1 to `MAX_DRAW_BYTES` bytes) from the system random generator; a failure is the NTSTATUS, the buffer is then not to be used.
pub fn fill_random(buffer: &mut [u8]) -> Result<(), u32> {
    if buffer.is_empty() || buffer.len() > MAX_DRAW_BYTES {
        Err(BAD_LENGTH_STATUS)
    } else {
        // SAFETY: `buffer` is a live writable slice whose length the call takes; no algorithm handle is needed with the system RNG flag.
        let status = unsafe { BCryptGenRandom(None, buffer, BCRYPT_USE_SYSTEM_PREFERRED_RNG) };
        if status.is_ok() {
            Ok(())
        } else {
            Err(status.0.cast_unsigned())
        }
    }
}
