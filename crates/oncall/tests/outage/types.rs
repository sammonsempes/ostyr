use rustls::{ServerConnection, StreamOwned};
use std::io;
use std::net::TcpStream;
use std::sync::mpsc::Receiver;


pub type Secure = StreamOwned<ServerConnection, TcpStream>;


/// What a peer does once it has taken a message whole; the receiver fires when the round is over.
pub type Act = fn(&mut Secure, &Receiver<()>) -> io::Result<()>;
