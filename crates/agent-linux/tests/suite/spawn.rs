use crate::support::{append, captured_logs, lines, scoped_logging, setup, EXEC, LEN_TWO, LINE_LIMIT, THREE, TWO};
use crate::types::TestResult;
use agent_channel::blocking::spawn_named;
use agent_channel::error::BlockingError;
use agent_channel::types::PauseFuture;
use agent_linux::blocking::{
    on_thread, CREDENTIALS_THREAD, CURSOR_SITE, CURSOR_THREAD, POLL_SITE, POLL_THREAD, POST_RELEASE_THREAD, SENSOR_EVENT_THREAD, STATE_THREAD,
};
use agent_linux::cursor::read_cursor;
use agent_linux::error::SourceError;
use agent_linux::model::{Follower, Paths, Report, SourceSettings, StateDir, Totals};
use agent_linux::run::{poll_blocking, run_source, tally};
use arc_swap::ArcSwap;
use std::io;
use std::sync::{Arc, Mutex};
use std::time::Duration;


pub fn refuse(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Err(io::Error::from(io::ErrorKind::WouldBlock))
}


pub fn drop_job(_name: &'static str, _job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    Ok(())
}


pub fn refuse_credentials_check(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == CREDENTIALS_THREAD {
        refuse(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub fn refuse_sensor_event(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == SENSOR_EVENT_THREAD {
        refuse(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub fn lose_sensor_event(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == SENSOR_EVENT_THREAD {
        drop_job(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub fn refuse_every_poll(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == POLL_THREAD {
        refuse(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub fn lose_the_poll(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == POLL_THREAD {
        drop_job(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub fn refuse_the_cursor_load(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == CURSOR_THREAD {
        refuse(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub fn refuse_the_post_release(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == POST_RELEASE_THREAD {
        refuse(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub fn refuse_the_state_open(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == STATE_THREAD {
        refuse(name, job)
    } else {
        spawn_named(name, job)
    }
}


const POLLS: u64 = 4;


const REFUSED_POLLS: u64 = 2;


pub fn quiet(_: Duration) -> PauseFuture {
    Box::pin(async {})
}


pub fn refused_error() -> SourceError {
    SourceError::Blocking {
        site: POLL_SITE,
        source: BlockingError::Unavailable {
            kind: io::ErrorKind::WouldBlock,
            code: None,
        },
    }
}


#[tokio::test]
async fn a_thread_that_cannot_start_or_is_lost_is_the_named_error_of_its_site() -> TestResult {
    let _log = scoped_logging();
    let refused = on_thread(refuse, "site", "name", || 1).await;
    assert!(matches!(
        refused,
        Err(SourceError::Blocking {
            site: "site",
            source: BlockingError::Unavailable { .. }
        })
    ));
    let lost = on_thread(drop_job, "site", "name", || 1).await;
    assert!(matches!(
        lost,
        Err(SourceError::Blocking {
            site: "site",
            source: BlockingError::Lost
        })
    ));
    assert_eq!(on_thread(spawn_named, "site", "name", || 1).await?, 1);
    Ok(())
}


#[tokio::test]
async fn a_poll_refused_twice_resumes_from_the_same_cursor_and_reads_each_line_once() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let first = format!("{EXEC}\n");
    let second = format!("{}\n", EXEC.replace("\"pid\":42", "\"pid\":43"));
    append(&setup.paths.export, &first)?;
    let follower = Arc::new(Mutex::new(Follower::default()));
    let state = Arc::new(StateDir {
        handle: setup.state.handle.try_clone()?,
    });
    let settings = Arc::new(SourceSettings {
        max_lines_per_poll: 1,
        ..SourceSettings::default()
    });
    let mut totals = Totals::default();
    for (index, spawn) in [spawn_named, refuse, refuse, spawn_named].into_iter().enumerate() {
        let paths = Paths {
            spawn,
            ..setup.paths.clone()
        };
        let outcome = poll_blocking(Arc::clone(&follower), Arc::clone(&state), paths, Arc::clone(&settings), LINE_LIMIT).await?;
        totals = tally(totals, outcome);
        if index == 0 {
            append(&setup.paths.export, &second)?;
        }
    }
    assert_eq!(
        (totals.polls, totals.failures, totals.spooled, totals.refused),
        (POLLS, REFUSED_POLLS, TWO, false)
    );
    let spooled = lines(&setup.paths.spool)?;
    assert_eq!(spooled.len(), LEN_TWO);
    assert!(spooled.first().is_some_and(|line| line.contains("\"pid\":42")));
    assert!(spooled.get(1).is_some_and(|line| line.contains("\"pid\":43")));
    let disk = read_cursor(&setup.state, &setup.paths.cursor_file)?;
    assert_eq!(disk.offset, (first.len() + second.len()) as u64);
    Ok(())
}


#[tokio::test]
async fn a_poll_refused_through_the_whole_run_changes_nothing_on_disk() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let paths = Paths {
        spawn: refuse_every_poll,
        ..setup.paths.clone()
    };
    append(&paths.export, &format!("{EXEC}\n"))?;
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let totals = run_source(&shared, &paths, LINE_LIMIT, TWO, &quiet).await?;
    assert_eq!((totals.failures, totals.spooled, totals.refused), (TWO, 0, true));
    assert!(!paths.spool.exists());
    assert_eq!(read_cursor(&setup.state, &paths.cursor_file)?.offset, 0);
    Ok(())
}


#[tokio::test]
async fn a_lost_poll_ends_the_source_with_the_named_error() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let paths = Paths {
        spawn: lose_the_poll,
        ..setup.paths.clone()
    };
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let ended = run_source(&shared, &paths, LINE_LIMIT, 1, &quiet).await;
    assert!(matches!(
        ended,
        Err(SourceError::Blocking {
            site: POLL_SITE,
            source: BlockingError::Lost
        })
    ));
    Ok(())
}


#[tokio::test]
async fn a_poisoned_follower_lock_ends_the_source_with_the_named_error() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let follower = Arc::new(Mutex::new(Follower::default()));
    let poisoner = Arc::clone(&follower);
    let joined = std::thread::spawn(move || {
        let _held = poisoner.lock();
        std::panic::resume_unwind(Box::new("poisoned on purpose"))
    })
    .join();
    assert!(joined.is_err());
    let ended = poll_blocking(
        follower,
        Arc::new(StateDir {
            handle: setup.state.handle.try_clone()?,
        }),
        setup.paths.clone(),
        Arc::new(SourceSettings::default()),
        LINE_LIMIT,
    )
    .await;
    assert!(matches!(
        ended,
        Err(SourceError::Blocking {
            site: POLL_SITE,
            source: BlockingError::Lost
        })
    ));
    Ok(())
}


#[tokio::test]
async fn a_refused_cursor_load_is_a_named_start_error() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let paths = Paths {
        spawn: refuse_the_cursor_load,
        ..setup.paths.clone()
    };
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let ended = run_source(&shared, &paths, LINE_LIMIT, 1, &quiet).await;
    assert!(matches!(
        ended,
        Err(SourceError::Blocking {
            site: CURSOR_SITE,
            source: BlockingError::Unavailable { .. }
        })
    ));
    Ok(())
}


#[test]
fn a_refused_poll_is_logged_on_entry_and_exit_only() -> TestResult {
    let mut totals = Totals::default();
    let logs = captured_logs(|| {
        totals = (0..THREE).fold(totals, |held, _| tally(held, Err(refused_error())));
    })?;
    assert_eq!(logs.matches("retrying every poll").count(), 1, "{logs}");
    assert_eq!((totals.failures, totals.refused), (THREE, true));
    let mut resumed = Totals::default();
    let exit_logs = captured_logs(|| resumed = tally(totals, Ok(Report::default())))?;
    assert_eq!(exit_logs.matches("run again").count(), 1, "{exit_logs}");
    assert!(!resumed.refused);
    let other = captured_logs(|| {
        tally(Totals::default(), Err(SourceError::NotRegular("x".into())));
    })?;
    assert!(other.contains("export poll failed"), "{other}");
    Ok(())
}


const TREE_DEPTH: usize = 4;


pub fn source_files(root: &std::path::Path) -> io::Result<Vec<std::path::PathBuf>> {
    let (_, files) = (0..TREE_DEPTH).try_fold((vec![root.to_path_buf()], Vec::new()), |(directories, mut files), _| {
        let mut deeper = Vec::new();
        for directory in directories {
            for entry in std::fs::read_dir(directory)? {
                let path = entry?.path();
                if path.is_dir() {
                    deeper.push(path);
                } else {
                    files.push(path);
                }
            }
        }
        io::Result::Ok((deeper, files))
    })?;
    Ok(files)
}


pub fn pool_call_offenders(root: &std::path::Path) -> io::Result<Vec<std::path::PathBuf>> {
    let pool_call = ["spawn", "blocking"].join("_");
    Ok(source_files(root)?
        .into_iter()
        .filter(|path| std::fs::read_to_string(path).is_ok_and(|text| text.contains(&pool_call)))
        .collect())
}


#[test]
fn no_blocking_pool_call_is_left_in_the_agent_source() -> TestResult {
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let offenders = pool_call_offenders(&root)?;
    assert!(offenders.is_empty(), "{offenders:?}");
    assert!(source_files(&root)?.iter().any(|path| path.ends_with("src/bin/ostyr-agent-linux.rs")));
    Ok(())
}


#[test]
fn a_pool_call_in_a_nested_file_is_found() -> TestResult {
    let dir = tempfile::tempdir()?;
    let nested = dir.path().join("a").join("b");
    std::fs::create_dir_all(&nested)?;
    std::fs::write(
        nested.join("deep.rs"),
        format!("fn x() {{ tokio::task::{}(|| 1); }}", ["spawn", "blocking"].join("_")),
    )?;
    std::fs::write(dir.path().join("clean.rs"), "fn y() {}")?;
    let offenders = pool_call_offenders(dir.path())?;
    assert_eq!(offenders, vec![nested.join("deep.rs")]);
    Ok(())
}


pub fn refuse_while_flagged(name: &'static str, job: Box<dyn FnOnce() + Send + 'static>) -> io::Result<()> {
    if name == POLL_THREAD && flag_path().exists() {
        refuse(name, job)
    } else {
        spawn_named(name, job)
    }
}


pub fn flag_path() -> std::path::PathBuf {
    std::env::temp_dir().join(format!("f021b-refuse-poll-{}", std::process::id()))
}


pub fn toggle_refusal(flag: &std::path::Path, export: &std::path::Path, line: &str) -> io::Result<()> {
    if flag.exists() {
        std::fs::remove_file(flag)?;
        io::Write::write_all(&mut std::fs::OpenOptions::new().append(true).open(export)?, line.as_bytes())
    } else {
        std::fs::write(flag, b"x")
    }
}


#[tokio::test]
async fn a_poll_accepted_then_refused_then_accepted_through_run_source_reads_each_line_once() -> TestResult {
    let _log = scoped_logging();
    let setup = setup()?;
    let paths = Paths {
        spawn: refuse_while_flagged,
        ..setup.paths.clone()
    };
    let first = format!("{EXEC}\n");
    let second = format!("{}\n", EXEC.replace("\"pid\":42", "\"pid\":43"));
    append(&paths.export, &first)?;
    let flag = flag_path();
    let export = paths.export.clone();
    let second_line = second.clone();
    let pause = move |_: Duration| -> PauseFuture {
        if let Err(error) = toggle_refusal(&flag, &export, &second_line) {
            tracing::error!(%error, "test pause failed");
        }
        Box::pin(async {})
    };
    let shared = Arc::new(ArcSwap::from_pointee(SourceSettings::default()));
    let totals = run_source(&shared, &paths, LINE_LIMIT, THREE, &pause).await?;
    assert_eq!((totals.polls, totals.failures, totals.spooled), (THREE, 1, TWO));
    let spooled = lines(&paths.spool)?;
    assert_eq!(spooled.len(), LEN_TWO);
    assert!(spooled.first().is_some_and(|line| line.contains("\"pid\":42")));
    assert!(spooled.get(1).is_some_and(|line| line.contains("\"pid\":43")));
    assert_eq!(read_cursor(&setup.state, &paths.cursor_file)?.offset, (first.len() + second.len()) as u64);
    std::fs::remove_file(flag_path())?;
    Ok(())
}
