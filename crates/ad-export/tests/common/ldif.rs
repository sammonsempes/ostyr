use ad_export::entry::{entry_json, write_entry, Counts};
use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use std::error::Error;


pub struct Line {
    pub name: String,
    pub value: Vec<u8>,
}


pub fn line_value(line: &str) -> Result<Line, Box<dyn Error>> {
    let (name, rest) = line.split_once(':').ok_or("no colon")?;
    let value = match rest.strip_prefix(':') {
        Some(encoded) => STANDARD.decode(encoded.trim())?,
        None => rest.trim_start().as_bytes().to_vec(),
    };
    Ok(Line {
        name: name.to_string(),
        value,
    })
}


pub fn blocks_of(ldif: &str) -> Result<Vec<Vec<Line>>, Box<dyn Error>> {
    ldif.split("\n\n")
        .filter(|block| !block.trim().is_empty() && !block.starts_with('#'))
        .map(|block| block.lines().map(line_value).collect())
        .collect()
}


pub fn merge<'a>(single: &[(&'a [u8], Vec<&'a [u8]>)]) -> Vec<(&'a [u8], Vec<&'a [u8]>)> {
    single
        .iter()
        .fold(Vec::new(), |mut merged: Vec<(&'a [u8], Vec<&'a [u8]>)>, (name, values)| {
            match merged.iter_mut().find(|(known, _)| known == name) {
                Some((_, list)) => list.extend(values.iter().copied()),
                None => merged.push((name, values.clone())),
            }
            merged
        })
}


pub fn entry_texts(raw: &[Line]) -> Result<(String, Counts), Box<dyn Error>> {
    let dn = &raw.iter().find(|line| line.name == "dn").ok_or("no dn")?.value;
    let attributes: Vec<(&[u8], Vec<&[u8]>)> = raw
        .iter()
        .filter(|line| line.name != "dn")
        .map(|line| (line.name.as_bytes(), vec![line.value.as_slice()]))
        .collect();
    let merged = merge(&attributes);
    let mapped = entry_json(dn, &merged);
    let mut out = Vec::new();
    write_entry(&mut out, &mapped.entry)?;
    Ok((String::from_utf8(out)?, mapped.counts))
}
