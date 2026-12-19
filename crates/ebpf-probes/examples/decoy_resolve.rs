use ebpf_probes::decoy_fs::{reason_word, resolve_all, REAL_HOST};
use std::error::Error;
use std::io::Write;


fn main() -> Result<(), Box<dyn Error>> {
    let paths: Vec<String> = std::env::args().skip(1).collect();
    let set = resolve_all(&paths, &REAL_HOST, &[])?;
    let mut stdout = std::io::stdout();
    set.files
        .iter()
        .try_for_each(|file| writeln!(stdout, "resolved index={} key={:?} skipped={}", file.index, file.key, file.skipped))?;
    set.refused
        .iter()
        .try_for_each(|(index, error)| writeln!(stdout, "refused index={index} reason={}", reason_word(error)))?;
    writeln!(stdout, "skipped_lines={}", set.skipped_lines)?;
    Ok(())
}
