//! `sshd` log lines read as login attempts. The name of a refused login is the peer's own text, spaces included: it is never given to the caller.

use crate::journald::digits;
use crate::suricata::clean_identity;
use std::net::IpAddr;


pub const FAILURE: &str = "failure";


pub const SUCCESS: &str = "success";


pub const PASSWORD_ACTION: &str = "ssh_login_password";


pub const KEY_ACTION: &str = "ssh_login_key";


pub const OTHER_ACTION: &str = "ssh_login_other";


pub const PASSWORD_METHOD: &str = "password";


pub const KEYBOARD_METHOD: &str = "keyboard-interactive/pam";


pub const PUBLIC_KEY_METHOD: &str = "publickey";


pub const HOST_KEY_METHOD: &str = "hostbased";


pub const PROTOCOL_WORD: &str = "ssh2";


/// What follows the port when `sshd` adds the key: a certificate id in it is the peer's text.
pub const KEY_TAIL: &str = " ssh2: ";


pub const PAM_PREFIX: &str = "error: PAM: ";


pub const PAM_REASONS: [&str; 4] = [
    "Authentication failure",
    "User not known to the underlying authentication module",
    "Permission denied",
    "Have exhausted maximum number of retries for service",
];


/// `sshd` cuts a line at this many bytes: an address at the end of such a line may be the start of another one.
pub const CUT_LINE_BYTES: usize = 500;


pub const MAX_PORT_DIGITS: usize = 5;


pub const SUCCESS_WORDS: usize = 9;


/// One login attempt; `user` is set on a success only, `source` and `port` are both set or both absent except for the PAM form, which has no port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SshLogin {
    pub outcome: &'static str,
    pub method: String,
    pub action: &'static str,
    pub source: Option<IpAddr>,
    pub port: Option<u16>,
    pub user: Option<String>,
}


/// An address without its zone, an IPv4-mapped one as IPv4.
pub fn address_of(text: &str) -> Option<IpAddr> {
    let bare = text.split_once('%').map_or(text, |(address, _)| address);
    bare.parse::<IpAddr>().ok().map(|found| found.to_canonical())
}


/// 1 to 5 digits giving 1 to 65 535.
pub fn port_of(text: &str) -> Option<u16> {
    Some(text)
        .filter(|found| found.len() <= MAX_PORT_DIGITS)
        .and_then(digits)
        .and_then(|value| u16::try_from(value).ok())
        .filter(|port| *port != 0)
}


pub fn is_method(text: &str) -> bool {
    !text.is_empty() && text.bytes().all(|symbol| symbol.is_ascii_lowercase() || symbol == b'-' || symbol == b'/')
}


/// What a rule may count: a refused `keyboard-interactive/pam` line repeats an attempt that its `error: PAM:` line already gave.
pub fn login_action(outcome: &str, method: &str) -> &'static str {
    match (outcome, method) {
        (_, PASSWORD_METHOD) | (SUCCESS, KEYBOARD_METHOD) => PASSWORD_ACTION,
        (_, PUBLIC_KEY_METHOD | HOST_KEY_METHOD) => KEY_ACTION,
        _ => OTHER_ACTION,
    }
}


/// The address and port `sshd` wrote last, read from the end: everything before them may be the peer's text.
pub fn last_source(text: &str) -> Option<(IpAddr, u16)> {
    let (head, port) = text.strip_suffix(PROTOCOL_WORD)?.strip_suffix(' ')?.rsplit_once(" port ")?;
    let (_, address) = head.rsplit_once(" from ")?;
    address_of(address).zip(port_of(port))
}


/// `Failed <method> for <name> from <address> port <port> ssh2`, with the key after it for a refused key.
pub fn failed_login(message: &str) -> Option<SshLogin> {
    let (method, rest) = message.strip_prefix("Failed ")?.split_once(" for ").filter(|(word, _)| is_method(word))?;
    let found = Some(rest)
        .filter(|text| method == PASSWORD_METHOD || !text.contains(KEY_TAIL))
        .and_then(last_source);
    Some(SshLogin {
        outcome: FAILURE,
        method: method.to_string(),
        action: login_action(FAILURE, method),
        source: found.map(|(address, _)| address),
        port: found.map(|(_, port)| port),
        user: None,
    })
}


/// `error: PAM: <reason> for <name> from <address>`: written for every password refused over keyboard-interactive.
pub fn failed_pam(message: &str) -> Option<SshLogin> {
    let text = message.strip_prefix(PAM_PREFIX)?;
    let rest = PAM_REASONS
        .iter()
        .find_map(|reason| text.strip_prefix(reason).and_then(|tail| tail.strip_prefix(" for ")))?;
    Some(SshLogin {
        outcome: FAILURE,
        method: KEYBOARD_METHOD.to_string(),
        action: PASSWORD_ACTION,
        source: rest
            .rsplit_once(" from ")
            .filter(|_| message.len() < CUT_LINE_BYTES)
            .and_then(|(_, address)| address_of(address)),
        port: None,
        user: None,
    })
}


/// `Accepted <method> for <name> from <address> port <port> ssh2`, read from the start with one space between the words.
pub fn accepted_login(message: &str) -> Option<SshLogin> {
    let words: Vec<&str> = message.splitn(SUCCESS_WORDS, ' ').collect();
    match words.as_slice() {
        ["Accepted", method, "for", name, "from", address, "port", port, tail]
            if is_method(method) && !name.is_empty() && (*tail == PROTOCOL_WORD || tail.starts_with("ssh2:")) =>
        {
            address_of(address).zip(port_of(port)).map(|(source, number)| SshLogin {
                outcome: SUCCESS,
                method: (*method).to_string(),
                action: login_action(SUCCESS, method),
                source: Some(source),
                port: Some(number),
                user: Some(clean_identity(name)),
            })
        }
        _ => None,
    }
}


/// The login attempt a line of `sshd` states, if any; the caller decides whether `sshd` wrote the line.
pub fn sshd_login(message: &str) -> Option<SshLogin> {
    failed_login(message).or_else(|| failed_pam(message)).or_else(|| accepted_login(message))
}
