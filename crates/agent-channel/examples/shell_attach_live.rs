//! Lab proof of the shell relay. `shell_attach_live <address> <server_name> <certificate> <key> <platform_ca> <session_id> <hello> <hold_seconds>` waits for its order, attaches the session, sends `hello` as agent output, prints what the platform sends and ends after the hold; `SHELL_LIVE_DELAY` seconds before `hello` (default 3) and `SHELL_LIVE_FLOOD` frames of 65 536 bytes after it.
use agent_channel::client::{connect_channel, subscribe};
use agent_channel::model::ClientTlsPaths;
use agent_channel::shell_client::{attach_shell, detached_resize};
use agent_channel::tls::client_config;
use agent_channel::types::{ShellReader, ShellWriter};
use futures_util::{stream, TryStreamExt};
use std::error::Error;
use std::io::{stdout, Write};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;
use tokio::time::{sleep, timeout};


const USAGE: &str = "usage: shell_attach_live <address> <server_name> <certificate> <key> <platform_ca> <session_id> <hello> <hold_seconds>";


const ARGUMENTS: usize = 9;


const PIPE_BYTES: usize = 65_536;


const ORDER_WAIT_SECONDS: u64 = 60;


const HELLO_DELAY_SECONDS: u64 = 3;


const DELAY_VARIABLE: &str = "SHELL_LIVE_DELAY";


const FLOOD_VARIABLE: &str = "SHELL_LIVE_FLOOD";


const FLOOD_BYTE: u8 = 0x41;


const FLOOD_FRAME_BYTES: usize = 65_536;


struct Pace {
    delay: u64,
    flood: u64,
    hold: u64,
}


fn agent_reader(hello: Vec<u8>, pace: Pace) -> ShellReader {
    Box::pin(stream::unfold(u64::MIN, move |step| {
        let said = hello.clone();
        async move {
            if step == u64::MIN {
                sleep(Duration::from_secs(pace.delay)).await;
                Some((Ok(said), step + 1))
            } else if step <= pace.flood {
                Some((Ok(vec![FLOOD_BYTE; FLOOD_FRAME_BYTES]), step + 1))
            } else {
                sleep(Duration::from_secs(pace.hold)).await;
                None
            }
        }
    }))
}


fn seconds_of(name: &str, default: u64) -> Result<u64, Box<dyn Error + Send + Sync>> {
    Ok(std::env::var(name).ok().map(|text| text.parse()).transpose()?.unwrap_or(default))
}


async fn attach(arguments: &[String]) -> Result<(), Box<dyn Error + Send + Sync>> {
    match arguments {
        [_program, address, server_name, certificate, key, platform_ca, session, hello, hold] => {
            let paths = ClientTlsPaths {
                certificate: PathBuf::from(certificate),
                key: PathBuf::from(key),
                platform_ca: PathBuf::from(platform_ca),
            };
            let config = client_config(&paths)?;
            let channel = connect_channel(address.parse::<SocketAddr>()?, config, server_name).await?;
            let orders = subscribe(channel.clone()).await?;
            let delivered: Vec<_> = timeout(Duration::from_secs(ORDER_WAIT_SECONDS), orders.try_collect()).await??;
            writeln!(stdout(), "orders delivered: {}", delivered.len())?;
            let (writer_end, mut display) = tokio::io::duplex(PIPE_BYTES);
            let writer: ShellWriter = Box::new(writer_end);
            let printing = tokio::spawn(async move {
                let mut received = Vec::new();
                tokio::io::AsyncReadExt::read_to_end(&mut display, &mut received).await?;
                stdout().write_all(&received)
            });
            let ended = attach_shell(
                channel,
                session,
                agent_reader(
                    hello.clone().into_bytes(),
                    Pace {
                        delay: seconds_of(DELAY_VARIABLE, HELLO_DELAY_SECONDS)?,
                        flood: seconds_of(FLOOD_VARIABLE, u64::MIN)?,
                        hold: hold.parse()?,
                    },
                ),
                writer,
                detached_resize(),
            )
            .await?;
            printing.await??;
            writeln!(stdout(), "\nattach ended: {ended:?}")?;
            Ok(())
        }
        _ => Err(USAGE.into()),
    }
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn Error + Send + Sync>> {
    tracing_subscriber::fmt().with_writer(std::io::stderr).try_init()?;
    let arguments: Vec<String> = std::env::args().collect();
    if arguments.len() == ARGUMENTS {
        attach(&arguments).await
    } else {
        Err(USAGE.into())
    }
}
