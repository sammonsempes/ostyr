#![cfg(windows)]
use windows::Win32::Security::Cryptography::{BCryptGenRandom, BCRYPT_USE_SYSTEM_PREFERRED_RNG};


/// The most bytes one draw fills.
pub const MAX_DRAW_BYTES: usize = 64;


/// Fills `buffer` (1 to `MAX_DRAW_BYTES` bytes) from the system random generator; a failure is the NTSTATUS, the buffer is then not to be used.
pub fn fill_random(buffer: &mut [u8]) -> Result<(), u32> {
    if buffer.is_empty() || buffer.len() > MAX_DRAW_BYTES {
        Err(0)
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
