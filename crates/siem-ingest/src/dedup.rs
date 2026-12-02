use crate::model::{Document, Identity};
use sha2::{Digest, Sha256};


pub const DOMAIN_TAG: &[u8] = b"ostyr.siem-ingest.insert-dedup.v1";


pub const TOKEN_SETTING: &str = "insert_deduplication_token";


pub const DEDUP_SETTING: &str = "deduplicate_insert";


pub const DEDUP_ENABLE: &str = "enable";


pub const DEDUP_DISABLE: &str = "disable";


/// The identities of a range in stream-sequence order; none when any document lacks one.
pub fn sorted_identities(documents: &[Document]) -> Option<Vec<Identity>> {
    let identities: Option<Vec<Identity>> = documents.iter().map(|document| document.identity).collect();
    identities.map(|mut list| {
        list.sort_by_key(|identity| (identity.sequence, identity.stored_nanos));
        list
    })
}


/// The lowercase hex SHA-256 of the tenant, the row count and each row's stream sequence and stored time in sequence order; never row text.
pub fn insert_token(tenant: &str, documents: &[Document]) -> Option<String> {
    sorted_identities(documents).map(|identities| {
        let head = Sha256::new()
            .chain_update(DOMAIN_TAG)
            .chain_update((tenant.len() as u64).to_be_bytes())
            .chain_update(tenant.as_bytes())
            .chain_update((identities.len() as u64).to_be_bytes());
        let digest = identities
            .iter()
            .fold(head, |state, identity| {
                state
                    .chain_update(identity.sequence.to_be_bytes())
                    .chain_update(identity.stored_nanos.to_be_bytes())
            })
            .finalize();
        digest.iter().map(|byte| format!("{byte:02x}")).collect()
    })
}


/// The URL settings of one insert: the token with `enable`, or `disable` for an insert that has no token.
pub fn dedup_params(token: Option<&str>) -> Vec<(&str, &str)> {
    token.map_or_else(
        || vec![(DEDUP_SETTING, DEDUP_DISABLE)],
        |value| vec![(TOKEN_SETTING, value), (DEDUP_SETTING, DEDUP_ENABLE)],
    )
}
