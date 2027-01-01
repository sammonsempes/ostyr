//! Usage: `terminal_socket_probe <module.yaml>`: serves the terminal pump on `GET /terminal/ws` through the real core-api server; the query picks the session (`echo`, `flood`, `hold`, `end`). Lab proofs only.
#[cfg(unix)]
mod body {
    use axum::extract::ws::WebSocketUpgrade;
    use axum::http::Uri;
    use axum::response::Response;
    use axum::routing::get;
    use axum::Router;
    use core_api::config::DEFAULT_LOG_LEVEL;
    use core_api::logging::reloadable_dispatch;
    use core_api::model::{Requirement, Rule};
    use core_api::server::{new_listener, run_module};
    use futures_util::{stream, StreamExt};
    use platform::serve::start_log_bridge;
    use platform::terminal_socket::{pump, terminal_channels, terminal_upgrade, Revocation, SessionSide, OUTPUT_FRAMES};
    use platform::terminal_wire::ClientItem;
    use platform::types::EndCause;
    use remote_shell::session::CloseReason;
    use std::error::Error;
    use std::future::ready;
    use std::io::{stderr, stdout, Write};
    use std::process::ExitCode;
    use std::time::Instant;
    use tokio::sync::mpsc::Sender;
    use tokio::sync::oneshot;
    use tracing_subscriber::fmt::writer::BoxMakeWriter;
    use zeroize::Zeroizing;


    const ROUTE: &str = "/terminal/ws";


    const FRAME_BYTES: usize = 65_536;


    const FLOOD_FRAMES: usize = 1_000_000;


    fn memory() -> String {
        std::fs::read_to_string("/proc/self/status")
            .unwrap_or_else(|error| error.to_string())
            .lines()
            .filter(|line| line.starts_with("VmRSS") || line.starts_with("VmHWM"))
            .collect::<Vec<_>>()
            .join(" ")
            .replace('\t', " ")
    }


    fn say(text: &str) {
        if let Err(error) = writeln!(stderr(), "{text}") {
            tracing::error!(%error, "stderr is gone");
        }
    }


    fn sizes(item: &ClientItem) -> String {
        match item {
            ClientItem::Data(data) => format!("data {}", data.len()),
            ClientItem::Resize { cols, rows } => format!("resize {cols}x{rows}"),
        }
    }


    /// The bytes an item sends back: a resize is only reported.
    fn echoed(item: ClientItem) -> Option<Zeroizing<Vec<u8>>> {
        say(&format!("  item {}", sizes(&item)));
        match item {
            ClientItem::Data(data) => Some(data),
            ClientItem::Resize { .. } => None,
        }
    }


    /// True when the pump still takes output; owned, so the session task can be spawned.
    async fn taken(output: Sender<Zeroizing<Vec<u8>>>, data: Zeroizing<Vec<u8>>) -> bool {
        output.send(data).await.is_ok()
    }


    async fn echo(side: SessionSide) {
        let SessionSide {
            input, output, end: _end, ..
        } = side;
        let items = stream::unfold(input, |mut waiting| async move { waiting.recv().await.map(|item| (item, waiting)) });
        let back = items.filter_map(|item| ready(echoed(item)));
        let sent = back
            .then(|data| taken(output.clone(), data))
            .take_while(|kept| ready(*kept))
            .count()
            .await;
        say(&format!("  echo: {sent} items sent back"));
    }


    async fn flood(side: SessionSide, frames: usize) {
        let offers = stream::iter(0..frames).then(|_frame| taken(side.output.clone(), Zeroizing::new(vec![b'y'; FRAME_BYTES])));
        let sent = offers.take_while(|kept| ready(*kept)).count().await;
        say(&format!("  flood: {sent} frames taken by the pump"));
        if side.end.send(CloseReason::AgentExit).is_err() {
            say("  flood: the pump had ended");
        }
    }


    async fn hold(side: SessionSide) {
        side.output.closed().await;
        say(&format!("  hold: {} items never read", side.input.len()));
    }


    async fn session(mode: String, side: SessionSide) {
        match mode.as_str() {
            "flood" => flood(side, FLOOD_FRAMES).await,
            "end" => flood(side, OUTPUT_FRAMES).await,
            "hold" => hold(side).await,
            _echo => echo(side).await,
        }
    }


    /// Nobody checks the caller of a probe: the sender is kept to the end of the socket.
    fn never_revoked(word: oneshot::Receiver<&'static str>) -> Revocation {
        Revocation {
            word,
            cause: EndCause::default(),
            session: "probe".to_owned(),
        }
    }


    async fn attach(uri: Uri, upgrade: WebSocketUpgrade) -> Response {
        let mode = uri.query().unwrap_or("echo").to_owned();
        terminal_upgrade(upgrade)
            .on_failed_upgrade(|_error| say("  upgrade failed"))
            .on_upgrade(move |socket| async move {
                let began = Instant::now();
                let (_kept, word) = oneshot::channel();
                let (ends, side) = terminal_channels();
                tokio::spawn(session(mode.clone(), side));
                say(&format!("open {mode} [{}]", memory()));
                let end = pump(socket, ends, never_revoked(word)).await;
                say(&format!("end {mode} {end} after {} ms [{}]", began.elapsed().as_millis(), memory()));
            })
    }


    pub async fn serve() -> Result<(), Box<dyn Error>> {
        let arguments: Vec<String> = std::env::args().skip(1).collect();
        let (dispatch, log) = reloadable_dispatch(BoxMakeWriter::new(stdout), DEFAULT_LOG_LEVEL);
        tracing::dispatcher::set_global_default(dispatch)?;
        start_log_bridge()?;
        let rule = Rule {
            requirement: Requirement::Session,
            sensitive: true,
        };
        let access = [(format!("GET {ROUTE}"), rule)].into_iter().collect();
        let router = Router::new().route(ROUTE, get(attach));
        Ok(run_module(&arguments, router, access, Vec::new(), &[], new_listener(), Some(log)).await?)
    }


    pub async fn main_exit() -> std::io::Result<ExitCode> {
        match serve().await {
            Ok(()) => Ok(ExitCode::SUCCESS),
            Err(error) => writeln!(stderr(), "{error}").map(|()| ExitCode::FAILURE),
        }
    }
}


#[cfg(unix)]
#[tokio::main]
async fn main() -> std::io::Result<std::process::ExitCode> {
    body::main_exit().await
}


#[cfg(not(unix))]
fn main() -> std::process::ExitCode {
    std::process::ExitCode::FAILURE
}
