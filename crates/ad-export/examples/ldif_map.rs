//! Usage: `ldif_map < ldapsearch.ldif > snapshot.json`: maps raw `ldapsearch -LLL` LDIF through the exporter's entry mapping (Linux only).
#[cfg(target_os = "linux")]
#[path = "../tests/common/ldif.rs"]
mod ldif;


#[cfg(target_os = "linux")]
mod linux {
    use crate::ldif::{blocks_of, entry_texts};
    use std::error::Error;
    use std::io::{stdin, stdout, Read, Write};

    pub fn run() -> Result<(), Box<dyn Error>> {
        let mut text = String::new();
        stdin().read_to_string(&mut text)?;
        let mapped = blocks_of(&text)?.iter().map(|block| entry_texts(block)).collect::<Result<Vec<_>, _>>()?;
        let texts: Vec<&str> = mapped.iter().map(|(entry, _)| entry.as_str()).collect();
        let mut out = stdout();
        writeln!(out, "[{}]", texts.join(","))?;
        Ok(())
    }
}


#[cfg(target_os = "linux")]
fn main() -> Result<(), Box<dyn std::error::Error>> {
    linux::run()
}


#[cfg(not(target_os = "linux"))]
fn main() {}
