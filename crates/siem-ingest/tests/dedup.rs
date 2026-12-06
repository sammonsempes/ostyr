use core_audit::error::AuditError;
use core_audit::log::{append, genesis_log};
use core_audit::model::NewEntry;
use sha2::{Digest, Sha256};
use siem_ingest::batcher::new_batcher;
use siem_ingest::dedup::{dedup_params, insert_token, sorted_identities, DOMAIN_TAG};
use siem_ingest::error::{InsertClass, InsertError};
use siem_ingest::model::{CycleReport, Delivery, Document, Identity, Pipeline, Wiring};
use siem_ingest::pipeline::{accept, new_pipeline, settle, PARTITION_CHUNK};
use siem_ingest::settings::{open_settings, IngestSettings};
use std::error::Error;
use std::fs;
use std::io;
use std::sync::Arc;
use tempfile::tempdir;
use time::OffsetDateTime;
use types::Calls;


#[path = "dedup_support/types.rs"]
mod types;


const STORED: u64 = 1_800_000_000_000_000_000;


const TENANT: &str = "tenant-a";


const OTHER_TENANT: &str = "tenant-b";


const ROWS: u64 = 250;


const SMALL_ROWS: u64 = 5;


const HEX_DIGEST_CHARS: usize = 64;


const SHUFFLED: [u64; 3] = [4, 2, 9];


const SORTED: [u64; 3] = [2, 4, 9];


const ASCENDING: [u64; 3] = [1, 2, 3];


const ROTATED: [u64; 3] = [3, 1, 2];


const OTHER_SHUFFLED: [u64; 3] = [7, 5, 6];


const OTHER_SORTED: [u64; 3] = [5, 6, 7];


const FIRST_PAIR: [u64; 2] = [1, 2];


const SECOND_PAIR: [u64; 2] = [1, 3];


const RECREATED_STORED: u64 = STORED + 2;


const FIRST_SEQUENCE: u64 = 10;


const SECOND_SEQUENCE: u64 = 11;


const UNORDERED: [u64; 3] = [30, 10, 20];


const ORDERED: [u64; 3] = [10, 20, 30];


const UNIDENTIFIED_TOKEN: u64 = 99;


const FIRST_CHUNK_END: u64 = 100;


const SECOND_CHUNK_START: u64 = 101;


const SECOND_CHUNK_END: u64 = 200;


const THIRD_CHUNK_START: u64 = 201;


const TWO_BATCHES: usize = 2;


const BAD_SEQUENCE: u64 = 2;


const LAST_SEQUENCE: u64 = 3;


fn identity(sequence: u64) -> Identity {
    Identity {
        sequence,
        stored_nanos: STORED + sequence,
    }
}


fn document(text: &str, identity: Option<Identity>) -> Document {
    Document {
        payload: text.as_bytes().to_vec(),
        timestamp: OffsetDateTime::UNIX_EPOCH,
        identity,
        agent_id: None,
    }
}


fn documents(sequences: &[u64]) -> Vec<Document> {
    sequences.iter().map(|sequence| document("row", Some(identity(*sequence)))).collect()
}


fn token_of(tenant: &str, sequences: &[u64]) -> Result<String, Box<dyn Error>> {
    insert_token(tenant, &documents(sequences)).ok_or_else(|| "no token".into())
}


fn framed(tenant: &str, identities: &[Identity]) -> String {
    let head = Sha256::new()
        .chain_update(DOMAIN_TAG)
        .chain_update((tenant.len() as u64).to_be_bytes())
        .chain_update(tenant.as_bytes())
        .chain_update((identities.len() as u64).to_be_bytes());
    let digest = identities
        .iter()
        .fold(head, |state, item| {
            state
                .chain_update(item.sequence.to_be_bytes())
                .chain_update(item.stored_nanos.to_be_bytes())
        })
        .finalize();
    digest.iter().map(|byte| format!("{byte:02x}")).collect()
}


fn payload(id: u64) -> String {
    format!(r#"{{"@timestamp":"2026-01-01T00:00:00Z","ecs":{{"version":"8.11"}},"event":{{"kind":"event"}},"message":"row-{id}"}}"#)
}


fn delivery(token: u64, sequence: Option<u64>, stored: Option<u64>, ids: &[&str]) -> Delivery {
    Delivery {
        subject: format!("events.{TENANT}"),
        payload: payload(token).into_bytes(),
        token,
        message_ids: ids.iter().map(|id| (*id).to_owned()).collect(),
        stored_nanos: stored,
        stream_sequence: sequence,
    }
}


fn sequenced(token: u64, sequence: u64) -> Delivery {
    delivery(token, Some(sequence), Some(STORED + sequence), &[])
}


fn rig(refuse_over: usize) -> Result<(Pipeline, Calls, tempfile::TempDir), Box<dyn Error>> {
    let dir = tempdir()?;
    let path = dir.path().join("ingest.yaml");
    fs::write(&path, "max_batch_messages: 1000\nretry_attempts: 1\n")?;
    let log = genesis_log(io::sink());
    let engine = Arc::new(open_settings(
        path,
        Box::new(move |entry: NewEntry| -> Result<_, AuditError> { append(&log, entry) }),
    )?);
    let calls: Calls = Arc::default();
    let seen = Arc::clone(&calls);
    let batcher = new_batcher(
        engine,
        Box::new(move |_tenant, documents| {
            seen.lock()
                .map_err(|_| "poisoned")?
                .push(documents.iter().map(|document| document.identity).collect());
            if documents.len() > refuse_over {
                Err(Box::new(InsertError::Class(InsertClass::TooManyParts)))
            } else {
                Ok(())
            }
        }),
        Box::new(|| OffsetDateTime::UNIX_EPOCH),
        Box::new(|_| {}),
    );
    let wiring = Wiring {
        fetch: Box::new(|_| Ok(Vec::new())),
        ack: Box::new(|_, _| Ok(())),
        dead_letter: Box::new(|_, _, _| Ok(())),
        progress: Arc::new(|| Ok(())),
        pulls: Default::default(),
    };
    Ok((new_pipeline(batcher, wiring), calls, dir))
}


fn feed(pipeline: &mut Pipeline, deliveries: Vec<Delivery>) {
    let mut report = CycleReport::default();
    deliveries
        .into_iter()
        .for_each(|item| accept(pipeline, &IngestSettings::default(), item, &mut report));
    let flushed = siem_ingest::batcher::flush(&mut pipeline.batcher);
    settle(pipeline, flushed, &mut report);
}


fn recorded(calls: &Calls) -> Result<Vec<Vec<Option<Identity>>>, Box<dyn Error>> {
    Ok(calls.lock().map_err(|_| "poisoned")?.clone())
}


fn sequences_of(call: &[Option<Identity>]) -> Vec<u64> {
    call.iter().flatten().map(|item| item.sequence).collect()
}


#[test]
fn the_token_is_the_lowercase_hex_sha256_of_the_framed_identities() -> Result<(), Box<dyn Error>> {
    let token = token_of(TENANT, &SHUFFLED)?;
    assert_eq!(token, framed(TENANT, &SORTED.map(identity)));
    assert_eq!(token.len(), HEX_DIGEST_CHARS);
    assert!(token
        .chars()
        .all(|character| character.is_ascii_digit() || ('a'..='f').contains(&character)));
    Ok(())
}


#[test]
fn the_token_does_not_depend_on_the_arrival_order() -> Result<(), Box<dyn Error>> {
    assert_eq!(token_of(TENANT, &ASCENDING)?, token_of(TENANT, &ROTATED)?);
    let order: Vec<u64> = sorted_identities(&documents(&OTHER_SHUFFLED))
        .ok_or("no identities")?
        .iter()
        .map(|item| item.sequence)
        .collect();
    assert_eq!(order, OTHER_SORTED.to_vec());
    Ok(())
}


#[test]
fn the_token_is_never_shared_across_tenants() -> Result<(), Box<dyn Error>> {
    assert_ne!(token_of(TENANT, &ASCENDING)?, token_of(OTHER_TENANT, &ASCENDING)?);
    assert_ne!(token_of("ab", &[1])?, token_of("a", &[1])?);
    Ok(())
}


#[test]
fn a_different_sequence_or_stored_time_or_count_is_a_different_token() -> Result<(), Box<dyn Error>> {
    assert_ne!(token_of(TENANT, &FIRST_PAIR)?, token_of(TENANT, &SECOND_PAIR)?);
    assert_ne!(token_of(TENANT, &FIRST_PAIR)?, token_of(TENANT, &ASCENDING)?);
    let recreated = [Identity {
        sequence: 1,
        stored_nanos: RECREATED_STORED,
    }];
    let original = [identity(1)];
    assert_ne!(framed(TENANT, &recreated), framed(TENANT, &original));
    let docs = vec![document("row", Some(recreated[0]))];
    assert_eq!(insert_token(TENANT, &docs), Some(framed(TENANT, &recreated)));
    assert_ne!(insert_token(TENANT, &docs), Some(token_of(TENANT, &[1])?));
    Ok(())
}


#[test]
fn the_token_never_covers_row_text() -> Result<(), Box<dyn Error>> {
    let first = vec![document("one", Some(identity(1)))];
    let second = vec![document("completely different text", Some(identity(1)))];
    assert_eq!(insert_token(TENANT, &first), insert_token(TENANT, &second));
    Ok(())
}


#[test]
fn a_message_without_both_values_gives_no_token() -> Result<(), Box<dyn Error>> {
    let mixed = vec![document("a", Some(identity(1))), document("b", None)];
    assert_eq!(insert_token(TENANT, &mixed), None);
    assert!(sorted_identities(&mixed).is_none());
    Ok(())
}


#[test]
fn an_insert_carries_the_token_and_enable_or_disable_alone() -> Result<(), Box<dyn Error>> {
    assert_eq!(
        dedup_params(Some("abc")),
        vec![("insert_deduplication_token", "abc"), ("deduplicate_insert", "enable")]
    );
    assert_eq!(dedup_params(None), vec![("deduplicate_insert", "disable")]);
    Ok(())
}


#[test]
fn a_delivery_becomes_an_identity_only_with_both_values() -> Result<(), Box<dyn Error>> {
    let (mut pipeline, calls, _dir) = rig(usize::MAX)?;
    feed(
        &mut pipeline,
        vec![
            delivery(1, Some(FIRST_SEQUENCE), Some(STORED), &[]),
            delivery(UNIDENTIFIED_TOKEN, Some(SECOND_SEQUENCE), None, &[]),
            delivery(BAD_SEQUENCE, None, Some(STORED), &[]),
        ],
    );
    let seen = recorded(&calls)?;
    let call = seen.first().ok_or("no insert")?;
    assert_eq!(
        call,
        &vec![
            Some(Identity {
                sequence: FIRST_SEQUENCE,
                stored_nanos: STORED
            }),
            None,
            None
        ]
    );
    Ok(())
}


#[test]
fn a_flush_orders_the_rows_by_stream_sequence_with_unidentified_rows_last() -> Result<(), Box<dyn Error>> {
    let (mut pipeline, calls, _dir) = rig(usize::MAX)?;
    let mut deliveries: Vec<Delivery> = UNORDERED.iter().map(|sequence| sequenced(*sequence, *sequence)).collect();
    deliveries.insert(1, delivery(UNIDENTIFIED_TOKEN, None, None, &[]));
    feed(&mut pipeline, deliveries);
    let seen = recorded(&calls)?;
    let call = seen.first().ok_or("no insert")?;
    assert_eq!(
        call.iter().map(|item| item.map(|found| found.sequence)).collect::<Vec<_>>(),
        ORDERED
            .iter()
            .map(|sequence| Some(*sequence))
            .chain(std::iter::once(None))
            .collect::<Vec<_>>()
    );
    Ok(())
}


#[test]
fn chunks_of_a_reversed_batch_are_contiguous_in_stream_sequence() -> Result<(), Box<dyn Error>> {
    let (mut pipeline, calls, _dir) = rig(PARTITION_CHUNK)?;
    let reversed: Vec<Delivery> = (1..=ROWS).map(|index| sequenced(index, ROWS + 1 - index)).collect();
    feed(&mut pipeline, reversed);
    let seen = recorded(&calls)?;
    let chunks: Vec<Vec<u64>> = seen.iter().skip(1).map(|call| sequences_of(call)).collect();
    assert_eq!(sequences_of(seen.first().ok_or("no insert")?), (1..=ROWS).collect::<Vec<_>>());
    assert_eq!(chunks.first(), Some(&(1..=FIRST_CHUNK_END).collect::<Vec<_>>()));
    assert_eq!(chunks.get(1), Some(&(SECOND_CHUNK_START..=SECOND_CHUNK_END).collect::<Vec<_>>()));
    assert_eq!(chunks.get(TWO_BATCHES), Some(&(THIRD_CHUNK_START..=ROWS).collect::<Vec<_>>()));
    Ok(())
}


#[test]
fn a_redelivered_identical_set_gives_the_same_token_in_any_arrival_order() -> Result<(), Box<dyn Error>> {
    let (mut first, first_calls, _first_dir) = rig(PARTITION_CHUNK)?;
    let (mut second, second_calls, _second_dir) = rig(PARTITION_CHUNK)?;
    feed(&mut first, (1..=ROWS).map(|index| sequenced(index, index)).collect());
    feed(&mut second, (1..=ROWS).map(|index| sequenced(index, ROWS + 1 - index)).collect());
    let tokens = |calls: &Calls| -> Result<Vec<Option<String>>, Box<dyn Error>> {
        Ok(recorded(calls)?
            .iter()
            .map(|call| {
                let docs: Vec<Document> = call.iter().map(|item| document("x", *item)).collect();
                insert_token(TENANT, &docs)
            })
            .collect())
    };
    let left = tokens(&first_calls)?;
    assert!(left.iter().all(Option::is_some));
    assert_eq!(left, tokens(&second_calls)?);
    Ok(())
}


#[test]
fn an_agent_whose_sequence_restarts_gets_new_tokens_for_new_events() -> Result<(), Box<dyn Error>> {
    let (mut pipeline, calls, _dir) = rig(usize::MAX)?;
    let agent_ids = ["agent-1"];
    feed(
        &mut pipeline,
        (1..=SMALL_ROWS)
            .map(|index| delivery(index, Some(index), Some(STORED), &agent_ids))
            .collect(),
    );
    feed(
        &mut pipeline,
        (1..=SMALL_ROWS)
            .map(|index| delivery(index, Some(SMALL_ROWS + index), Some(STORED), &agent_ids))
            .collect(),
    );
    let seen = recorded(&calls)?;
    let tokens: Vec<Option<String>> = seen
        .iter()
        .map(|call| insert_token(TENANT, &call.iter().map(|item| document("x", *item)).collect::<Vec<_>>()))
        .collect();
    assert_eq!(tokens.len(), TWO_BATCHES);
    assert!(tokens.iter().all(Option::is_some));
    assert_ne!(tokens.first(), tokens.get(1));
    Ok(())
}


#[test]
fn a_dead_letter_is_not_in_the_rows_the_token_covers() -> Result<(), Box<dyn Error>> {
    let (mut pipeline, calls, _dir) = rig(usize::MAX)?;
    let mut bad = sequenced(BAD_SEQUENCE, BAD_SEQUENCE);
    bad.payload = b"not json".to_vec();
    feed(&mut pipeline, vec![sequenced(1, 1), bad, sequenced(LAST_SEQUENCE, LAST_SEQUENCE)]);
    let seen = recorded(&calls)?;
    let call = seen.first().ok_or("no insert")?;
    assert_eq!(sequences_of(call), vec![1, LAST_SEQUENCE]);
    let docs: Vec<Document> = call.iter().map(|item| document("x", *item)).collect();
    assert_eq!(insert_token(TENANT, &docs), Some(framed(TENANT, &[identity(1), identity(LAST_SEQUENCE)])));
    Ok(())
}
