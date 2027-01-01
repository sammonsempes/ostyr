use std::io;
use std::sync::LazyLock;
use tracing::Dispatch;


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


pub fn force_anchor() {
    LazyLock::force(&ANCHOR);
}
