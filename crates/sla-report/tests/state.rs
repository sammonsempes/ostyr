mod common;


use common::types::TestResult;
use core_config::error::ConfigError;
use sla_report::error::StateError;
use sla_report::state::{read_state, write_state};
use sla_report::types::StateMap;
use std::fs;
use std::path::Path;
use tempfile::tempdir;


const END: i64 = 1_792_972_800;


const NEXT_END: i64 = 1_793_577_600;


#[test]
fn a_missing_file_is_an_empty_state() -> TestResult {
    let directory = tempdir()?;
    let state = read_state(&directory.path().join("absent.yaml"))?;
    assert!(state.is_empty());
    Ok(())
}


#[test]
fn a_written_state_reads_back_and_is_replaced_whole() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("state.yaml");
    let first = StateMap::from([("weekly-web".to_owned(), END)]);
    write_state(&path, &first)?;
    assert_eq!(read_state(&path)?, first);
    let second = StateMap::from([("weekly-web".to_owned(), NEXT_END), ("monthly-db".to_owned(), END)]);
    write_state(&path, &second)?;
    assert_eq!(read_state(&path)?, second);
    assert_eq!(fs::read_dir(directory.path())?.count(), 1);
    Ok(())
}


#[test]
fn a_corrupt_file_stops_the_read() -> TestResult {
    let directory = tempdir()?;
    let path = directory.path().join("state.yaml");
    fs::write(&path, "- not\n- a map\n")?;
    assert!(matches!(read_state(&path), Err(StateError::Config(_))));
    Ok(())
}


#[test]
fn a_directory_in_place_of_the_file_stops_the_read() -> TestResult {
    let directory = tempdir()?;
    assert!(matches!(read_state(directory.path()), Err(StateError::Config(_))));
    Ok(())
}


#[test]
fn a_path_through_a_file_is_not_an_empty_state() -> TestResult {
    let directory = tempdir()?;
    let plain = directory.path().join("plain");
    fs::write(&plain, b"x")?;
    let outcome = read_state(&plain.join("state.yaml"));
    match cfg!(windows) {
        true => assert!(outcome.is_ok_and(|state| state.is_empty())),
        false => assert!(matches!(outcome, Err(StateError::Config(ConfigError::Io { .. })))),
    }
    Ok(())
}


#[test]
fn a_path_without_a_directory_is_refused() -> TestResult {
    let result = write_state(Path::new("/"), &StateMap::new());
    assert!(matches!(result, Err(StateError::NoParent)));
    Ok(())
}


#[test]
fn a_missing_directory_is_an_io_error() -> TestResult {
    let directory = tempdir()?;
    let result = write_state(&directory.path().join("absent").join("state.yaml"), &StateMap::new());
    assert!(matches!(result, Err(StateError::Io(_))));
    Ok(())
}


#[test]
fn a_target_that_cannot_be_replaced_is_an_io_error() -> TestResult {
    let directory = tempdir()?;
    let target = directory.path().join("state.yaml");
    fs::create_dir(&target)?;
    fs::write(target.join("held"), b"x")?;
    let result = write_state(&target, &StateMap::new());
    assert!(matches!(result, Err(StateError::Io(_))));
    Ok(())
}
