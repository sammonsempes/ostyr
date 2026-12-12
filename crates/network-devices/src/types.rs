use aes::{Aes128, Aes192, Aes256};


/// Hashes the concatenation of the given parts; production passes only the SHA-2 functions of `snmp_usm`.
pub type HashFn = fn(&[&[u8]]) -> Vec<u8>;


pub type Aes128Encryptor = cfb_mode::Encryptor<Aes128>;


pub type Aes192Encryptor = cfb_mode::Encryptor<Aes192>;


pub type Aes256Encryptor = cfb_mode::Encryptor<Aes256>;


pub type Aes128Decryptor = cfb_mode::Decryptor<Aes128>;


pub type Aes192Decryptor = cfb_mode::Decryptor<Aes192>;


pub type Aes256Decryptor = cfb_mode::Decryptor<Aes256>;
