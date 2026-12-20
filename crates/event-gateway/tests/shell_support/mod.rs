use crate::nats_stub::{frame, lock, matches, Outgoing, Stub};
use std::io::{self, Write};


/// Delivers one message to every subscription whose pattern matches `subject`, on any connection; returns how many received it.
pub fn deliver_to_subscribers(stub: &Stub, subject: &str, headers: Option<String>, payload: &[u8]) -> io::Result<usize> {
    let state = lock(&stub.hub);
    let out = Outgoing {
        target: subject.to_owned(),
        subject: None,
        ack_reply: None,
        headers,
        payload: payload.to_vec(),
    };
    let targets: Vec<&(usize, String, String)> = state.subs.iter().filter(|(_, pattern, _)| matches(pattern, subject)).collect();
    targets.iter().try_for_each(|(connection, _, sid)| {
        let (_, mut writer) = state
            .writers
            .iter()
            .find(|(candidate, _)| candidate == connection)
            .ok_or_else(|| io::Error::other("no writer"))
            .and_then(|(id, socket)| socket.try_clone().map(|clone| (*id, clone)))?;
        writer.write_all(&frame(&out, sid))
    })?;
    Ok(targets.len())
}
