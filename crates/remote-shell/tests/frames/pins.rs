use crate::types::TestResult;
use remote_shell::frames_model::{INPUT_WINDOW, KIND_TAKEN};
use std::path::{Path, PathBuf};


const EXPECTED_TAKES: usize = 2;


const MAX_DEPTH: usize = 4;


/// The second frame of a cut item and the end of the session.
const TWO_FRAMES: usize = 2;


const MIRRORED_END_CONSTANTS: usize = 12;


fn sources_under(root: &Path) -> Result<Vec<PathBuf>, std::io::Error> {
    let (_dirs, files) = (0..MAX_DEPTH).try_fold((vec![root.to_path_buf()], Vec::new()), |(dirs, mut files), _level| {
        let mut next = Vec::new();
        dirs.iter().try_for_each(|dir| {
            std::fs::read_dir(dir)?.try_for_each(|entry| {
                let path = entry?.path();
                if path.is_dir() {
                    next.push(path);
                } else if path.extension().is_some_and(|extension| extension == "rs") {
                    files.push(path);
                }
                Ok::<(), std::io::Error>(())
            })
        })?;
        Ok::<_, std::io::Error>((next, files))
    })?;
    Ok(files)
}


fn count_in(root: &str, needle: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let base = Path::new(env!("CARGO_MANIFEST_DIR")).join(root);
    sources_under(&base)?
        .iter()
        .try_fold(0, |total, path| Ok(total + std::fs::read_to_string(path)?.matches(needle).count()))
}


#[test]
fn production_holds_one_take_and_never_the_injected_channel_forms() -> TestResult {
    assert_eq!(count_in("src", "take_secret(")?, EXPECTED_TAKES);
    let frames = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/frames.rs"))?;
    assert_eq!(frames.matches("take_secret(").count(), 1);
    assert_eq!(frames.matches("open_channel(").count(), 1);
    assert_eq!(count_in("../platform/src", "take_secret(")?, 0);
    assert_eq!(count_in("src", "open_secret(")?, 0);
    ["open_channel_limited", "open_channel_with", "Faults"].iter().try_for_each(|name| {
        assert_eq!(count_in("src", name)?, 0);
        assert_eq!(count_in("../platform/src", name)?, 0);
        Ok::<(), Box<dyn std::error::Error>>(())
    })
}


#[test]
fn the_end_words_mirror_the_gateway_constants() -> TestResult {
    let gateway = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../event-gateway/src/shell_stream.rs"))?;
    let listed: Vec<(u8, String)> = gateway
        .lines()
        .filter_map(|line| line.strip_prefix("pub const END_"))
        .filter_map(|rest| rest.split_once(": u8 = "))
        .filter_map(|(name, value)| Some((value.trim_end_matches(';').parse().ok()?, name.to_owned())))
        .collect();
    assert_eq!(listed.len(), MIRRORED_END_CONSTANTS);
    listed.iter().for_each(|(byte, name)| {
        let word = remote_shell::frames::end_word(&[*byte]);
        assert_eq!(word.to_ascii_uppercase(), *name);
    });
    Ok(())
}


fn gateway_constant(gateway: &str, start: &str) -> Result<usize, Box<dyn std::error::Error>> {
    let value = gateway
        .lines()
        .find_map(|line| line.strip_prefix(start))
        .ok_or("the gateway constant is gone")?;
    Ok(value.trim_end_matches(';').parse()?)
}


/// One message below the window, an item cut in two, one end: all of it fits the gateway's queue, or async-nats drops a message.
#[test]
fn the_window_fits_the_gateways_queue() -> TestResult {
    let gateway = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("../event-gateway/src/shell_stream.rs"))?;
    let capacity = gateway_constant(&gateway, "pub const SHELL_SUBSCRIPTION_CAPACITY: usize = ")?;
    assert!(INPUT_WINDOW + TWO_FRAMES <= capacity);
    assert_eq!(gateway_constant(&gateway, "pub const KIND_TAKEN: u8 = ")?, usize::from(KIND_TAKEN));
    Ok(())
}
