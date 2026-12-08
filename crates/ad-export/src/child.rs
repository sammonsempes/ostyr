//! The child entry point: reads one request frame, does the work, writes one reply; the hooks exist so the tests can make it fail.

use crate::request::{Reply, Request, FRAME_PREFIX_BYTES, REQUEST_MAX_BYTES};
use std::hint::black_box;
use std::io::{Read, Write};
use std::thread;
use std::time::Duration;


pub const EXIT_OK: u8 = 0;


pub const EXIT_FAILED: u8 = 4;


pub const OVERFLOW_STACK_BYTES: usize = 67_108_864;


pub const FLOOD_BYTE: u8 = b'a';


pub const GARBAGE: &[u8] = b"not a reply";


pub const DONE: &str = "done";


fn read_request(input: &mut dyn Read) -> Result<Request, u8> {
    let mut prefix = [0u8; FRAME_PREFIX_BYTES];
    input.read_exact(&mut prefix).map_err(|_| EXIT_FAILED)?;
    let length = u32::from_be_bytes(prefix) as usize;
    (length <= REQUEST_MAX_BYTES).then_some(()).ok_or(EXIT_FAILED)?;
    let mut body = vec![0u8; length];
    input.read_exact(&mut body).map_err(|_| EXIT_FAILED)?;
    serde_json::from_slice(&body).map_err(|_| EXIT_FAILED)
}


/// Touches more stack than the child's limit allows when run in the child.
#[inline(never)]
pub fn overflow_stack() {
    let frame = [1u8; OVERFLOW_STACK_BYTES];
    black_box(&frame);
}


/// Allocates and fills `bytes`, which aborts the child when that is past its address-space limit.
pub fn allocate(bytes: usize) {
    let block = vec![1u8; bytes];
    black_box(&block);
}


fn done() -> Reply {
    Reply { text: DONE.to_owned() }
}


/// Does the request's work; an `Err` is the exit code and nothing is replied (`EXIT_OK` leaves whatever the hook wrote as the output).
pub fn act(request: Request, output: &mut dyn Write) -> Result<Reply, u8> {
    match request {
        Request::Echo { text } => Ok(Reply { text }),
        Request::Overflow => {
            overflow_stack();
            Ok(done())
        }
        Request::Memory { bytes } => {
            allocate(bytes as usize);
            Ok(done())
        }
        Request::Hang { millis, note: _ } => {
            thread::sleep(Duration::from_millis(millis));
            Ok(done())
        }
        Request::Flood { bytes } => output
            .write_all(&vec![FLOOD_BYTE; bytes as usize])
            .map(|()| done())
            .map_err(|_| EXIT_FAILED),
        Request::Garbage => output.write_all(GARBAGE).map_err(|_| EXIT_FAILED).and(Err(EXIT_OK)),
        Request::Exit { code } => Err(code),
        Request::Panic => std::panic::resume_unwind(Box::new(DONE)),
    }
}


fn serve_request(input: &mut dyn Read, output: &mut dyn Write) -> Result<(), u8> {
    let request = read_request(input)?;
    let reply = act(request, output)?;
    serde_json::to_writer(&mut *output, &reply).map_err(|_| EXIT_FAILED)?;
    output.flush().map_err(|_| EXIT_FAILED)
}


/// The child's exit code: `EXIT_OK` after a reply, `EXIT_FAILED` for a bad frame or a refused write.
pub fn child_main(input: &mut dyn Read, output: &mut dyn Write) -> u8 {
    serve_request(input, output).map_or_else(|code| code, |()| EXIT_OK)
}
