use core_export::collector_line::CANARY_VALUE_MAX_CHARS;


/// Output characters of one rendered peer value, the cut marker included.
pub const MAX_VISIBLE_CHARS: usize = CANARY_VALUE_MAX_CHARS;


/// One byte of peer text: printable ASCII as is, a backslash and every other byte as `\xNN`.
pub fn visible_unit(byte: u8) -> String {
    if byte == b'\\' || !(b' '..=b'~').contains(&byte) {
        format!("\\x{byte:02x}")
    } else {
        char::from(byte).to_string()
    }
}


fn cut_marker(omitted: usize) -> String {
    format!("[+{omitted} bytes cut]")
}


/// The input bytes that can be rendered when the marker naming the others has to fit as well.
fn kept_bytes(bytes: &[u8], max_chars: usize) -> usize {
    bytes
        .iter()
        .enumerate()
        .scan(0usize, |used, (index, byte)| {
            *used += visible_unit(*byte).len();
            (*used + cut_marker(bytes.len() - index - 1).len() <= max_chars).then_some(index + 1)
        })
        .last()
        .unwrap_or(0)
}


/// Peer bytes as at most `max_chars` characters of 0x20 to 0x7E; what does not fit is counted in a final `[+N bytes cut]`.
pub fn visible_bytes(bytes: &[u8], max_chars: usize) -> String {
    let start = bytes
        .iter()
        .take(max_chars.saturating_add(1))
        .map(|byte| visible_unit(*byte))
        .collect::<String>();
    if start.len() <= max_chars {
        start
    } else {
        let kept = kept_bytes(bytes, max_chars);
        let text = bytes.iter().take(kept).map(|byte| visible_unit(*byte)).collect::<String>();
        format!("{text}{}", cut_marker(bytes.len() - kept)).chars().take(max_chars).collect()
    }
}
