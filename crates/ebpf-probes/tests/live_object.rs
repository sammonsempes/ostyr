#![cfg(feature = "ebpf-live-test")]
//! Where the production object comes from; as root, one thread, with `OSTYR_EXPECTED_SOURCE` (`embedded` or `file`) and `OSTYR_REFERENCE_OBJECT`.

use ebpf_probes::error::LoadError;
use ebpf_probes::loader::{load_exec_probe, object_bytes, run_exec_probe, OBJECT_SOURCE};
use ebpf_probes::object::{ObjectError, EXEC_OBJECT_PATH};
use ebpf_probes::shape::{ShapeError, CGROUP_PROBE, CGROUP_RING_NAME, EXEC_PROBE, FILE_PROBE};
use std::error::Error;
use std::fs;
use std::io;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, LazyLock, Mutex};


const OBJECT_MODE: u32 = 0o644;


const NO_SUCH_FILE: i32 = 2;


const FOREIGN_RING_NAME: &str = "CGROUP_EVENTX";


const SOURCE_TEXT: &str = "exec probe: kernel object source ";


static ANCHOR: LazyLock<tracing::Dispatch> = LazyLock::new(|| tracing::Dispatch::new(tracing_subscriber::fmt().with_writer(io::sink).finish()));


#[derive(Clone, Debug, Default)]
struct Sink(Arc<Mutex<Vec<u8>>>);


impl io::Write for Sink {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.0.lock().map_err(|_| io::Error::other("poisoned"))?.write(bytes)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


/// Puts back at drop what the disk held at `EXEC_OBJECT_PATH`.
struct Disk {
    held: Option<Vec<u8>>,
}


impl Drop for Disk {
    fn drop(&mut self) {
        place(self.held.as_deref())
            .inspect_err(|error| tracing::error!(%error, "object not put back"))
            .ok();
    }
}


fn place(content: Option<&[u8]>) -> io::Result<()> {
    match content {
        Some(bytes) => {
            fs::write(EXEC_OBJECT_PATH, bytes)?;
            fs::set_permissions(EXEC_OBJECT_PATH, fs::Permissions::from_mode(OBJECT_MODE))
        }
        None => match fs::remove_file(EXEC_OBJECT_PATH) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => Err(error),
            _ => Ok(()),
        },
    }
}


fn disk_with(content: Option<&[u8]>) -> io::Result<Disk> {
    let held = Path::new(EXEC_OBJECT_PATH).exists().then(|| fs::read(EXEC_OBJECT_PATH)).transpose()?;
    let disk = Disk { held };
    place(content)?;
    Ok(disk)
}


fn is_embedded() -> Result<bool, Box<dyn Error>> {
    match std::env::var("OSTYR_EXPECTED_SOURCE")?.as_str() {
        "embedded" => Ok(true),
        "file" => Ok(false),
        _ => Err("OSTYR_EXPECTED_SOURCE is neither embedded nor file".into()),
    }
}


fn reference() -> Result<Vec<u8>, Box<dyn Error>> {
    Ok(fs::read(std::env::var("OSTYR_REFERENCE_OBJECT")?)?)
}


/// The probes of one production run: the names its only poll delivered.
fn run_once() -> Result<Vec<&'static str>, LoadError> {
    let mut names = Vec::new();
    run_exec_probe(&AtomicBool::new(false), 1, 0, &mut || None, &mut |_, _| (), &mut |drains| {
        names.extend(drains.iter().map(|entry| entry.name))
    })?;
    Ok(names)
}


fn every_probe() -> Vec<&'static str> {
    vec![EXEC_PROBE.name, FILE_PROBE.name, CGROUP_PROBE.name]
}


/// The reference object with one map renamed, so its shape is another one.
fn foreign() -> Result<Vec<u8>, Box<dyn Error>> {
    let mut bytes = reference()?;
    let places: Vec<usize> = bytes
        .windows(CGROUP_RING_NAME.len())
        .enumerate()
        .filter(|(_, window)| *window == CGROUP_RING_NAME.as_bytes())
        .map(|(place, _)| place)
        .collect();
    places.iter().for_each(|place| {
        bytes
            .iter_mut()
            .skip(*place)
            .zip(FOREIGN_RING_NAME.bytes())
            .for_each(|(byte, wanted)| *byte = wanted);
    });
    Ok(bytes)
}


#[test]
fn the_object_is_the_one_given_byte_for_byte() -> Result<(), Box<dyn Error>> {
    let _disk = disk_with(Some(&reference()?))?;
    assert!(object_bytes()? == reference()?, "the object is not the reference one");
    Ok(())
}


#[test]
fn the_three_probes_attach_with_the_object_on_disk() -> Result<(), Box<dyn Error>> {
    let _disk = disk_with(Some(&reference()?))?;
    assert_eq!(run_once()?, every_probe());
    Ok(())
}


#[test]
fn with_no_file_on_disk_only_the_embedded_object_attaches() -> Result<(), Box<dyn Error>> {
    let _disk = disk_with(None)?;
    let started = run_once();
    if is_embedded()? {
        assert_eq!(started?, every_probe());
    } else {
        assert!(
            matches!(started, Err(LoadError::Object(ObjectError::Open { errno: NO_SUCH_FILE, .. }))),
            "{started:?}"
        );
    }
    Ok(())
}


#[test]
fn a_foreign_file_on_disk_never_replaces_the_embedded_object() -> Result<(), Box<dyn Error>> {
    let _disk = disk_with(Some(&foreign()?))?;
    let refusal = LoadError::Shape(ShapeError::ExtraMap);
    assert_eq!(load_exec_probe(Path::new(EXEC_OBJECT_PATH)).err(), Some(refusal));
    let started = run_once();
    if is_embedded()? {
        assert_eq!(started?, every_probe());
    } else {
        assert_eq!(started, Err(refusal));
    }
    Ok(())
}


#[test]
fn each_start_logs_the_source_word() -> Result<(), Box<dyn Error>> {
    LazyLock::force(&ANCHOR);
    let _disk = disk_with(Some(&reference()?))?;
    let sink = Sink::default();
    let writer = sink.clone();
    let subscriber = tracing_subscriber::fmt().with_ansi(false).with_writer(move || writer.clone()).finish();
    tracing::subscriber::with_default(subscriber, run_once)?;
    let text = String::from_utf8(sink.0.lock().map_err(|_| "poisoned")?.clone())?;
    let expected = if is_embedded()? { "embedded" } else { "file" };
    assert_eq!(OBJECT_SOURCE, expected);
    let words: Vec<&str> = text
        .lines()
        .filter_map(|line| line.split_once(SOURCE_TEXT))
        .map(|(_, word)| word)
        .collect();
    assert_eq!(words, [expected], "{text}");
    Ok(())
}
