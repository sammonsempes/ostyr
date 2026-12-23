use crate::audit::audit_time;
use crate::recording::{read_good_part, recording_header, Header, RecordingError, MAX_RECORDING_BYTES_CEILING};
use crate::recording_files::{open_regular, recording_name};
use crate::recording_files_model::{FilesError, HeldEntry, RecordingDir};
use crate::recording_read_model::{AbandonedFile, HashVerdict, OpenedRecording, ReadError, ReadParts, ReadProof, READ_LIMITS};
use crate::serve::get_session;
use crate::store::check_requester;
use crate::store_model::SessionRow;
use crate::types::Seconds;
use core_audit::log::append_declared;
use core_audit::model::{Actor, ActorKind, NewEntry, Outcome};
use core_pg::scope::{tenant_of, TenantScope};
use std::fs::File;
use std::io::{BufReader, Read, Seek};
use time::OffsetDateTime;


pub const AUDIT_READ: &str = "shell.recording_read";


pub const READ_MODULE: &str = "remote_shell.recording_read";


pub const READ_AUDIT_KEYS: [&str; 2] = ["shell_id", "reader"];


/// The header the recording of this row must carry: the file name alone proves nothing, one directory holds every tenant's files.
pub fn header_of(scope: &TenantScope, row: &SessionRow) -> Header {
    Header {
        session_id: row.session_id.clone(),
        tenant: tenant_of(scope).to_owned(),
        requester: row.requester.clone(),
        asset: row.asset.clone(),
        ticket: row.ticket.clone(),
        opened_at: row.opened_at,
    }
}


/// Streams a stale session's file up to its last good frame; a failed read is an error, so a passing fault is never recorded as a short file.
pub fn abandoned_file(dir: &RecordingDir, expected: &Header) -> Result<AbandonedFile, FilesError> {
    match open_regular(dir, &expected.session_id)? {
        HeldEntry::Absent => Ok(AbandonedFile::Absent),
        HeldEntry::NotRegular => Ok(AbandonedFile::NotRegular),
        HeldEntry::Opened(file, metadata) => {
            let size = metadata.len();
            match read_good_part(&mut BufReader::new(file), &READ_LIMITS) {
                Ok(part) if part.header == *expected => Ok(AbandonedFile::Proved { part, size }),
                Ok(_other) => Ok(AbandonedFile::Foreign),
                Err(RecordingError::Read { source, .. }) => Err(FilesError::Read(source.kind())),
                Err(_invalid) => Ok(AbandonedFile::NoHeader { size }),
            }
        }
    }
}


/// Only a closed session whose recording is not marked deleted is read.
pub fn check_readable(row: &SessionRow) -> Result<(), ReadError> {
    if row.closed_at.is_none() {
        Err(ReadError::StillOpen)
    } else if row.recording_deleted_at.is_some() {
        Err(ReadError::Deleted)
    } else {
        Ok(())
    }
}


/// Written before the file is opened: it says who was let in, not that a file was there.
pub fn read_entry(tenant: &str, session_id: &str, reader: &str, at: OffsetDateTime) -> NewEntry {
    let parameters = [("shell_id", session_id), ("reader", reader)];
    NewEntry {
        timestamp: at,
        actor: Actor {
            kind: ActorKind::User,
            id: reader.to_owned(),
        },
        tenant: tenant.to_owned(),
        module: READ_MODULE.to_owned(),
        action: AUDIT_READ.to_owned(),
        target: session_id.to_owned(),
        outcome: Outcome::Success,
        request_id: AUDIT_READ.to_owned(),
        justification: None,
        parameters: parameters.into_iter().map(|(key, value)| (key.to_owned(), value.to_owned())).collect(),
    }
}


/// The file, judged on its handle and by its own header, then set back to its start.
pub fn open_for_read(dir: &RecordingDir, expected: &Header) -> Result<File, ReadError> {
    match open_regular(dir, &expected.session_id)? {
        HeldEntry::Absent => Err(ReadError::Missing),
        HeldEntry::NotRegular => Err(ReadError::NotRegular),
        HeldEntry::Opened(_file, metadata) if metadata.len() > MAX_RECORDING_BYTES_CEILING => Err(ReadError::TooLarge),
        HeldEntry::Opened(mut file, _metadata) => match recording_header(&mut file) {
            Ok(header) if header == *expected => {
                file.rewind().map_err(|error| FilesError::Read(error.kind()))?;
                Ok(file)
            }
            Err(RecordingError::Read { source, .. }) => Err(FilesError::Read(source.kind()).into()),
            _other => Err(ReadError::NotProved),
        },
    }
}


/// Register, audit, open: a read that cannot be audited is refused. The caller checked the reader's permission and runs this on a blocking thread.
pub async fn read_recording_file(
    mut parts: ReadParts<'_, '_>,
    scope: &TenantScope,
    session_id: &str,
    reader: &str,
    now: Seconds,
) -> Result<OpenedRecording, ReadError> {
    recording_name(session_id)?;
    check_requester(reader).map_err(|_refused| ReadError::Reader)?;
    let at = audit_time(now).ok_or(ReadError::Clock)?;
    let row = get_session(&mut parts.exec, scope, session_id).await?.ok_or(ReadError::Unknown)?;
    check_readable(&row)?;
    append_declared(parts.audit, read_entry(tenant_of(scope), session_id, reader, at), &READ_AUDIT_KEYS)?;
    let file = open_for_read(parts.dir, &header_of(scope, &row))?;
    Ok(OpenedRecording { file, row })
}


/// The bytes and hash the row vouches for; the flag says that they are a whole recording's.
pub fn vouched(row: &SessionRow) -> Option<(&[u8], u64, bool)> {
    let whole = row.recording_hash.as_deref().zip(row.recording_bytes);
    let partial = row.recording_partial_hash.as_deref().zip(row.recording_partial_bytes);
    whole
        .or(partial)
        .map(|(hash, bytes)| (hash, bytes.unsigned_abs(), row.recording_hash.is_some()))
}


/// Streams the file against its row: a whole recording must end where the row says, an abandoned one may go on after its last good frame.
pub fn prove_recording(opened: OpenedRecording) -> Result<ReadProof, RecordingError> {
    let OpenedRecording { file, row } = opened;
    let size = file.metadata().map_err(|source| RecordingError::Read { frame: 0, source })?.len();
    let expected = vouched(&row);
    let length = expected.map_or(size, |(_hash, bytes, _whole)| bytes);
    let part = read_good_part(&mut BufReader::new(file.take(length)), &READ_LIMITS)?;
    let verdict = match expected {
        None => HashVerdict::Unproved,
        Some((hash, bytes, whole)) if hash == part.hash && (!whole || size == bytes) => HashVerdict::Match,
        Some(_other) => HashVerdict::Mismatch,
    };
    Ok(ReadProof {
        frames: part.frames,
        final_hash: part.hash,
        verdict,
    })
}
