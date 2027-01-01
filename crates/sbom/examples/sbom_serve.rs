//! Live proof of `GET /sbom/diff` over a real store: `sbom_serve <seed|serve> <endpoint> <ca> <access> <secret> <bucket> <region> <tenant> <listen>`.

use axum::Extension;
use core_api::model::ApiIdentity;
use core_pg::scope::{tenant_scope, TenantScope};
use ed25519_dalek::SigningKey;
use sbom::api::{sbom_backend, sbom_router};
use sbom::model::{DocumentMeta, Limits, SignedDocument, Store, StoreMethod, TrustedKey};
use sbom::signing::{memory_signer, sign_document};
use sbom::store::{diff_report, exchange, object_keys, put_version};
use sbom::store_settings::StoreSettings;
use sbom::transport::open_https_store;
use sbom::types::TrustedKeys;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};


const SEED: [u8; 32] = [42; 32];


const KEY_ID: &str = "example";


const TIMEOUT_MILLIS: u64 = 300_000;


const ARGUMENTS: usize = 10;


const SMALL_ARTEFACT: &str = "debian-12";


const FIRST_TENANT: &str = "a";


const PRIVATE_ARTEFACT: &str = "only-a";


const BIG_ARTEFACT: &str = "big";


const BIG_COMPONENTS: usize = 100_000;


const BIG_BYTES: usize = 64 * 1024 * 1024 - 1024;


const SECOND_VERSION: u64 = 2;


const THIRD_VERSION: u64 = 3;


fn meta(tenant: &str, artefact: &str, version: u64) -> DocumentMeta {
    DocumentMeta {
        tenant: tenant.to_owned(),
        artefact: artefact.to_owned(),
        version,
    }
}


fn scope(tenant: &str) -> Result<TenantScope, core_pg::error::PgError> {
    tenant_scope(tenant)
}


fn small(version: &str, extra: &str) -> String {
    format!(
        r#"{{"bomFormat":"CycloneDX","components":[{{"type":"library","name":"a","version":"{version}","purl":"pkg:cargo/a@{version}"}}{extra}]}}"#
    )
}


fn big(version: &str) -> String {
    let components: Vec<String> = (0..BIG_COMPONENTS)
        .map(|index| format!(r#"{{"type":"library","name":"c{index}","version":"{version}","purl":"pkg:cargo/c{index}@{version}"}}"#))
        .collect();
    let head = format!(r#"{{"bomFormat":"CycloneDX","components":[{}],"padding":""#, components.join(","));
    let tail = r#""}"#;
    let padding = BIG_BYTES.saturating_sub(head.len() + tail.len());
    format!("{head}{}{tail}", "p".repeat(padding))
}


fn put(store: &Store, tenant: &str, artefact: &str, version: u64, text: &str) -> Result<(), Box<dyn std::error::Error>> {
    let document_meta = meta(tenant, artefact, version);
    let limits = Limits::default();
    let signer = memory_signer(SigningKey::from_bytes(&SEED));
    let signature = sign_document(text.as_bytes(), &document_meta, KEY_ID, &*signer, &limits)?;
    let document = SignedDocument {
        bytes: text.as_bytes().to_vec(),
        meta: document_meta,
        signature,
    };
    put_version(store, &scope(tenant)?, &document, &limits)?;
    Ok(())
}


fn seed(store: &Store, tenant: &str) -> Result<(), Box<dyn std::error::Error>> {
    let extra_b = r#",{"type":"library","name":"b","version":"1","purl":"pkg:cargo/b@1"}"#;
    put(store, tenant, SMALL_ARTEFACT, 1, &small("1", ""))?;
    put(store, tenant, SMALL_ARTEFACT, SECOND_VERSION, &small("2", extra_b))?;
    put(store, tenant, SMALL_ARTEFACT, THIRD_VERSION, &small("3", ""))?;
    let keys = object_keys(&scope(tenant)?, &meta(tenant, SMALL_ARTEFACT, THIRD_VERSION))?;
    exchange(store, StoreMethod::Put, &keys.document, small("9", extra_b).into_bytes(), 0)?;
    if tenant == FIRST_TENANT {
        put(store, tenant, PRIVATE_ARTEFACT, 1, &small("1", ""))?;
        put(store, tenant, PRIVATE_ARTEFACT, SECOND_VERSION, &small("2", ""))?;
    }
    put(store, tenant, BIG_ARTEFACT, 1, &big("1"))?;
    put(store, tenant, BIG_ARTEFACT, SECOND_VERSION, &big("2"))?;
    Ok(())
}


fn unix_now() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).map_or(0, |elapsed| elapsed.as_secs())
}


#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let arguments: Vec<String> = std::env::args().collect();
    let [_program, mode, endpoint, ca_file, access_key_file, secret_key_file, bucket, region, tenant, listen] =
        <[String; ARGUMENTS]>::try_from(arguments).map_err(|rejected| format!("expected {ARGUMENTS} arguments, got {}", rejected.len()))?;
    let store = open_https_store(&StoreSettings {
        endpoint,
        bucket,
        region,
        ca_file: Some(PathBuf::from(ca_file)),
        access_key_file: PathBuf::from(access_key_file),
        secret_key_file: PathBuf::from(secret_key_file),
        connect_millis: TIMEOUT_MILLIS,
        read_millis: TIMEOUT_MILLIS,
        total_millis: TIMEOUT_MILLIS,
    })?;
    let mut out = std::io::stdout();
    if mode == "seed" {
        seed(&store, &tenant)?;
        writeln!(out, "seeded {tenant}")?;
    } else {
        let keys = TrustedKeys::from([(
            KEY_ID.to_owned(),
            TrustedKey {
                public_key: SigningKey::from_bytes(&SEED).verifying_key(),
                not_before: 0,
                not_after: u64::MAX,
                revoked: false,
            },
        )]);
        let backend = sbom_backend(Arc::new(store), Arc::new(keys), Limits::default(), unix_now, diff_report);
        let identity = ApiIdentity {
            module: "sbom".to_owned(),
            tenant: tenant.clone(),
            generation: 1,
        };
        let router = sbom_router::<()>(backend).layer(Extension(Arc::new(identity)));
        let listener = tokio::net::TcpListener::bind(&listen).await?;
        writeln!(out, "serving {tenant} on {listen}")?;
        out.flush()?;
        axum::serve(listener, router).await?;
    }
    Ok(())
}
