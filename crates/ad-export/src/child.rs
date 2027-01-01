//! The child entry point: reads one request frame, does the work, writes one reply; the hooks exist so the tests can make it fail.

use crate::directory::bind_text;
use crate::request::{BindRequest, Reply, Request, SearchRequest, FRAME_PREFIX_BYTES, PASSWORD_MAX_BYTES, REQUEST_MAX_BYTES};
use crate::search::search_in_child;
use secrecy::SecretString;
use std::hint::black_box;
use std::io::{self, Read, Write};
use std::thread;
use std::time::Duration;
use tokio::runtime::{Builder, Runtime};
use zeroize::Zeroizing;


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
        Request::Bind(_) | Request::Search(_) => Err(EXIT_FAILED),
    }
}


/// A single-threaded runtime with the timer and the sockets.
pub fn current_thread_runtime() -> io::Result<Runtime> {
    Builder::new_current_thread().enable_all().build()
}


/// The password frame: 4 bytes big endian length (1 to `PASSWORD_MAX_BYTES`), then the UTF-8 bytes; the buffer is zeroized on drop.
pub fn read_password(input: &mut dyn Read) -> Result<SecretString, u8> {
    let mut prefix = [0u8; FRAME_PREFIX_BYTES];
    input.read_exact(&mut prefix).map_err(|_| EXIT_FAILED)?;
    let length = u32::from_be_bytes(prefix) as usize;
    (1..=PASSWORD_MAX_BYTES).contains(&length).then_some(()).ok_or(EXIT_FAILED)?;
    let mut body = Zeroizing::new(vec![0u8; length]);
    input.read_exact(&mut body).map_err(|_| EXIT_FAILED)?;
    let text = std::str::from_utf8(&body).map_err(|_| EXIT_FAILED)?;
    Ok(SecretString::from(text))
}


/// Runs the connect and bind on a runtime from `build` (injected so a refusal is testable); the reply text is `ok` or an outcome label.
pub fn bind_reply(build: fn() -> io::Result<Runtime>, request: &BindRequest, password: SecretString) -> Result<Reply, u8> {
    let runtime = build().map_err(|_| EXIT_FAILED)?;
    Ok(Reply {
        text: runtime.block_on(bind_text(request, password)),
    })
}


/// Runs the search on a runtime from `build`; the output is the entry frames then one end frame, never a JSON reply.
pub fn search_reply(build: fn() -> io::Result<Runtime>, request: &SearchRequest, password: SecretString, output: &mut dyn Write) -> Result<(), u8> {
    let runtime = build().map_err(|_| EXIT_FAILED)?;
    runtime.block_on(search_in_child(request, password, output)).map_err(|_| EXIT_FAILED)
}


fn write_reply(reply: &Reply, output: &mut dyn Write) -> Result<(), u8> {
    serde_json::to_writer(&mut *output, reply).map_err(|_| EXIT_FAILED)?;
    output.flush().map_err(|_| EXIT_FAILED)
}


fn serve_request(input: &mut dyn Read, output: &mut dyn Write) -> Result<(), u8> {
    match read_request(input)? {
        Request::Bind(bind) => bind_reply(current_thread_runtime, &bind, read_password(input)?).and_then(|reply| write_reply(&reply, output)),
        Request::Search(search) => search_reply(current_thread_runtime, &search, read_password(input)?, output),
        other => act(other, output).and_then(|reply| write_reply(&reply, output)),
    }
}


/// The child's exit code: `EXIT_OK` after a reply, `EXIT_FAILED` for a bad frame or a refused write.
pub fn child_main(input: &mut dyn Read, output: &mut dyn Write) -> u8 {
    serve_request(input, output).map_or_else(|code| code, |()| EXIT_OK)
}
