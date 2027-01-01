use siem_ingest::reader_profile::{pins, CHECK_MAX_ROWS};
use std::io::{self, BufRead, BufReader, Read};
use std::iter::from_fn;
use std::net::TcpStream;


pub fn read_request(stream: &mut TcpStream) -> io::Result<String> {
    let mut reader = BufReader::new(stream.try_clone()?);
    let lines: Vec<String> = from_fn(|| {
        let mut line = String::new();
        reader.read_line(&mut line).ok().filter(|count| *count > 0).map(|_| line)
    })
    .take_while(|line| line != "\r\n")
    .collect();
    let length = lines
        .iter()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .and_then(|value| value.trim().parse::<u64>().ok())
        })
        .unwrap_or(0);
    let head = lines.concat();
    let mut body = String::new();
    reader.take(length).read_to_string(&mut body)?;
    Ok(format!("{head}\r\n\r\n{body}"))
}


pub fn reply_body(request: &str) -> String {
    if request.contains("EXISTS") || request.contains("toUInt64") {
        "0\n".to_owned()
    } else if request.contains("settings") {
        pins(&[], CHECK_MAX_ROWS)
            .iter()
            .map(|(name, _)| format!("{name}\n"))
            .chain(["readonly\n".to_owned()])
            .collect()
    } else if request.contains("count") && !request.contains("GROUP") {
        "{\"live\":0}\n".to_owned()
    } else if request.contains("bytes") {
        "{\"bytes\":0}\n".to_owned()
    } else {
        String::new()
    }
}
