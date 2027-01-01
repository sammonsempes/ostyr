use futures_util::stream::SplitSink;
use std::time::Duration;
use tokio::io::DuplexStream;
use tokio::task::JoinHandle;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::WebSocketStream;


/// One side of a relay, over an in-memory link.
pub type Socket = WebSocketStream<DuplexStream>;


pub type Speaker = SplitSink<Socket, Message>;


/// What a side was told, with the virtual time of each message.
pub type Heard = JoinHandle<Vec<(Duration, Message)>>;
