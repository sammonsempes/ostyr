//! Usage: `terminal_dial_probe <base_url> <ca.pem> <dials> <seconds>`: the token is the first line of stdin, the next lines close the sockets and end. Lab proofs only.
use core_auth::random::os_random;
use futures_util::{SinkExt, StreamExt};
use secrecy::SecretString;
use std::error::Error;
use std::io::{stdin, stdout, Write};
use std::net::{IpAddr, Ipv4Addr};
use std::path::PathBuf;
use std::time::Instant;
use tokio_tungstenite::tungstenite::Message;
use web_ui::client::build_client;
use web_ui::config::DEFAULT_LIMITS;
use web_ui::model::ApiSection;
use web_ui::server::new_state;
use web_ui::terminal_dial::dial;
use web_ui::types::PlatformSocket;


const SOURCE: IpAddr = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));


const PAGES: usize = 16;


/// The tag of typed bytes on the platform's wire, then three bytes.
const TYPED: &[u8] = b"\0abc";


fn say(text: &str) -> std::io::Result<()> {
    writeln!(stdout(), "{text}")
}


fn line() -> std::io::Result<String> {
    let mut text = String::new();
    stdin().read_line(&mut text)?;
    Ok(text.trim_end().to_owned())
}


async fn echoed(socket: &mut PlatformSocket) -> bool {
    let sent = socket.send(Message::binary(TYPED)).await.is_ok();
    sent && matches!(socket.next().await, Some(Ok(message)) if message == Message::binary(TYPED))
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn Error>> {
    tracing::subscriber::set_global_default(tracing_subscriber::fmt().with_ansi(false).finish())?;
    let mut arguments = std::env::args().skip(1);
    let api = ApiSection {
        base_url: arguments.next().ok_or("no base_url")?,
        ca: arguments.next().map(PathBuf::from),
        timeout_seconds: 0,
        max_connections: PAGES,
    };
    let dials: usize = arguments.next().ok_or("no count")?.parse()?;
    let timeout_seconds = arguments.next().ok_or("no seconds")?.parse()?;
    let client = build_client(&ApiSection { timeout_seconds, ..api })?;
    let state = new_state(client, DEFAULT_LIMITS, Box::new(|| 0), Box::new(|| 0), os_random);
    let token = SecretString::from(line()?);
    let mut sockets = Vec::new();
    for i in 0..dials {
        let began = Instant::now();
        let opened = dial(&state, SOURCE, &token, SecretString::from(format!("lab-ticket-{i}"))).await;
        let took = began.elapsed().as_millis();
        match opened {
            Ok(mut socket) => {
                let echo = echoed(&mut socket).await;
                say(&format!("dial {i}: open after {took} ms, echo {echo}"))?;
                sockets.push(socket);
            }
            Err(refusal) => say(&format!("dial {i}: {refusal} after {took} ms"))?,
        }
    }
    say(&format!("held {}", sockets.len()))?;
    line()?;
    drop(sockets);
    say("dropped")?;
    line()?;
    Ok(())
}
