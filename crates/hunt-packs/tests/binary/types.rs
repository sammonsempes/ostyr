use std::io;
use std::net::TcpListener;


pub type Stub = fn(&TcpListener) -> io::Result<()>;
