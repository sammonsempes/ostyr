use std::net::SocketAddr;


pub type Responder<'a> = dyn Fn(usize, &[u8]) -> Vec<(Vec<u8>, SocketAddr)> + 'a;
