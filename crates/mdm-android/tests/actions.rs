use mdm_android::actions::{actions_json, Action, MAX_ACTIONS};
use mdm_android::error::ActionsError;
use std::error::Error;
use std::io::{self, Write};


const ISSUED_AT: i64 = 5;


const ID: &str = "00112233445566778899aabbccddeeff";


struct FailingWriter;


impl Write for FailingWriter {
    fn write(&mut self, _buffer: &[u8]) -> io::Result<usize> {
        Err(io::Error::from(io::ErrorKind::BrokenPipe))
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}


fn lock(id: &str) -> Action {
    Action::Lock { id: id.to_string() }
}


fn written(actions: Vec<Action>) -> Result<String, Box<dyn Error>> {
    let mut buffer = Vec::new();
    actions_json(&mut buffer, ISSUED_AT, actions)?;
    Ok(String::from_utf8(buffer)?)
}


#[test]
fn a_lock_action_is_written_as_declared() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        written(vec![lock(ID)])?,
        format!(r#"{{"v":1,"issued_at":5,"actions":[{{"type":"lock","id":"{ID}"}}]}}"#)
    );
    assert_eq!(written(Vec::new())?, r#"{"v":1,"issued_at":5,"actions":[]}"#);
    Ok(())
}


#[test]
fn the_cap_is_inclusive() -> Result<(), Box<dyn Error>> {
    assert!(written(vec![lock(ID); MAX_ACTIONS]).is_ok());
    let over = written(vec![lock(ID); MAX_ACTIONS + 1]);
    assert!(over.is_err_and(
        |error| matches!(error.downcast_ref::<ActionsError>(), Some(ActionsError::TooManyActions { count }) if *count == MAX_ACTIONS + 1)
    ));
    Ok(())
}


#[test]
fn only_32_lowercase_hex_ids_are_written() -> Result<(), Box<dyn Error>> {
    let bad = [
        "00112233445566778899AABBCCDDEEFF",
        "00112233445566778899aabbccddeef",
        "00112233445566778899aabbccddeeff0",
        "00112233445566778899aabbccddeefg",
        "",
    ];
    assert!(bad
        .iter()
        .all(|id| written(vec![lock(ID), lock(id)])
            .is_err_and(|error| matches!(error.downcast_ref::<ActionsError>(), Some(ActionsError::BadActionId)))));
    Ok(())
}


#[test]
fn a_failing_writer_keeps_its_cause() -> Result<(), Box<dyn Error>> {
    let error = actions_json(FailingWriter, ISSUED_AT, vec![lock(ID)]);
    assert!(matches!(&error, Err(ActionsError::Write(_))));
    assert!(error.err().is_some_and(|failure| failure.source().is_some()));
    Ok(())
}
