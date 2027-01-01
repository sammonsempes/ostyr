use crate::error::SyncError;
use crate::snmp_error::SnmpError;
use crate::snmp_usm::SALT_BYTES;
use aes::{Aes128, Aes192, Aes256};
use alerts::model::Lease;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::time::Duration;


/// Hashes the concatenation of the given parts; production passes only the SHA-2 functions of `snmp_usm`.
pub type HashFn = fn(&[&[u8]]) -> Vec<u8>;


pub type Aes128Encryptor = cfb_mode::Encryptor<Aes128>;


pub type Aes192Encryptor = cfb_mode::Encryptor<Aes192>;


pub type Aes256Encryptor = cfb_mode::Encryptor<Aes256>;


pub type Aes128Decryptor = cfb_mode::Decryptor<Aes128>;


pub type Aes192Decryptor = cfb_mode::Decryptor<Aes192>;


pub type Aes256Decryptor = cfb_mode::Decryptor<Aes256>;


pub type FillFn = fn(&mut [u8]) -> Result<(), getrandom::Error>;


pub type IdFn = fn() -> Result<u32, SnmpError>;


pub type SaltFn = fn() -> Result<[u8; SALT_BYTES], SnmpError>;


pub type SendFn<'a> = dyn FnMut(&[u8]) -> io::Result<()> + 'a;


pub type ReceiveFn<'a> = dyn FnMut(&mut [u8], Duration) -> io::Result<Option<(usize, SocketAddr)>> + 'a;


pub type ElapsedFn<'a> = dyn FnMut() -> Duration + 'a;


/// Opens the migrated PostgreSQL lease of a module file; production is `sync::open_postgres`.
pub type OpenFuture<'a> = Pin<Box<dyn Future<Output = Result<Lease, SyncError>> + 'a>>;


pub type OpenerFn = for<'a> fn(&'a str) -> OpenFuture<'a>;
