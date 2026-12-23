use alerts::backend::MAX_CONNECTIONS;
use alerts::error::StoreError as LeaseError;
use core_api::model::ApiIdentity;
use core_audit::log::{append, genesis_log};
use core_config::reload::{ReloadContext, ReloadEngine};
use core_pg::connect::connect_current;
use core_pg::error::PgError;
use core_pg::scope::tenant_scope;
use core_pg::settings::{open_settings, PgSettings};
use pg_fake::certs::{loopback, make_pki};
use pg_fake::fake::{self, int8_cell, Fake, Mode, Reply, INT8_OID, TEXT_OID};
use pg_fake::types::Handler;
use rcgen::SanType;
use remote_shell::access_api_model::{ApproveInput, NewAccess, NewDeployment, PendingInput};
use remote_shell::api::{get_flow, list_flow};
use remote_shell::api_model::ListQuery;
use remote_shell::backend::{bound, pg_access_backend, pg_backend, pg_execute, pg_store_fn};
use remote_shell::command_request::PENDING_COMMAND_SQL;
use remote_shell::error::StoreError;
use remote_shell::error::{ApprovalError, RequestError};
use remote_shell::open::AccessKind;
use remote_shell::request::READ_SQL;
use remote_shell::request_model::RequestKind;
use remote_shell::store::{LIST_AFTER_SQL, LIST_SQL, SESSION_SQL};
use remote_shell::store_model::{Cell, ListFilter, Param, Statement};
use std::error::Error;
use std::io::sink;
use std::sync::Arc;
use std::time::Duration;
use tempfile::{tempdir, TempDir};
use tokio::sync::mpsc::UnboundedReceiver;
use tokio::sync::Semaphore;


const DRAIN_LIMIT: usize = 100;


const PAGE: u32 = 10;


const BOOL_OID: i32 = 16;


const BYTEA_OID: i32 = 17;


const STATEMENT_TIMEOUT_SECS: u64 = 5;


const CURSOR_HUGE: usize = 10_000;


const OPENED: i64 = 1_800_000_000;


const HASH_LEN: usize = 32;


const FRAMES: i64 = 3;


const BAD_INT8_LEN: usize = 3;


const FORCED_PARAMS: usize = 5;


const BOUND_STATEMENTS: usize = 2;


const BAD_REQUEST: u16 = 400;


const NOT_FOUND: u16 = 404;


const OK: u16 = 200;


const BYTES: [u8; 2] = [1, 2];


const IDX_BYTES: usize = 2;


const IDX_NULL: usize = 3;


const IDX_TEXT: usize = 4;


const IDX_BAD_TEXT: usize = 5;


const IDX_BOOL: usize = 6;


const BAD_UTF8: [u8; 2] = [0xff, 0xfe];


pub struct Served {
    pub engine: Arc<ReloadEngine<PgSettings>>,
    pub fake: Fake,
    pub _dir: TempDir,
}


fn text(value: &str) -> Option<Vec<u8>> {
    Some(value.as_bytes().to_vec())
}


fn columns() -> Vec<i32> {
    vec![
        TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID, INT8_OID, INT8_OID, TEXT_OID, INT8_OID, BYTEA_OID, INT8_OID, BYTEA_OID, INT8_OID, INT8_OID,
    ]
}


pub fn session_cells(session: &str, requester: &str) -> Vec<Option<Vec<u8>>> {
    vec![
        text(session),
        text(requester),
        text("host-1"),
        text("INC-1"),
        int8_cell(OPENED),
        int8_cell(OPENED + 1),
        text("user_close"),
        int8_cell(FRAMES),
        Some(vec![1; HASH_LEN]),
        int8_cell(0),
        None,
        None,
        None,
    ]
}


fn parameters_of(sql: &str) -> Vec<i32> {
    if sql.contains("(opened_at, session_id) <") {
        vec![TEXT_OID, TEXT_OID, TEXT_OID, BOOL_OID, INT8_OID, INT8_OID, TEXT_OID]
    } else if sql.contains("session_id = $2") {
        vec![TEXT_OID, TEXT_OID]
    } else {
        vec![TEXT_OID, TEXT_OID, TEXT_OID, BOOL_OID, INT8_OID]
    }
}


pub fn typed(sql: &str, rows: Vec<Vec<Option<Vec<u8>>>>) -> Reply {
    Reply::Typed {
        parameters: parameters_of(sql),
        columns: columns(),
        rows,
    }
}


pub fn session_handler(rows: fn() -> Vec<Vec<Option<Vec<u8>>>>) -> Handler {
    Arc::new(move |sql| {
        if sql.contains("FROM remote_shell_sessions") && sql.contains("tenant = $1") {
            typed(sql, rows())
        } else if sql.contains("FROM remote_shell_sessions") {
            Reply::Error("42601")
        } else {
            Reply::Done
        }
    })
}


pub fn one_session() -> Vec<Vec<Option<Vec<u8>>>> {
    vec![session_cells("s-1", "alice")]
}


pub fn two_sessions_one_hostile() -> Vec<Vec<Option<Vec<u8>>>> {
    vec![session_cells("s-1", "alice"), session_cells("s-2", "al ice")]
}


pub fn failing_handler(reply: fn() -> Reply) -> Handler {
    Arc::new(move |_sql| reply())
}


pub fn drain<Item>(receiver: &mut UnboundedReceiver<Item>) -> Vec<Item> {
    std::iter::repeat_with(|| receiver.try_recv())
        .take(DRAIN_LIMIT)
        .take_while(Result::is_ok)
        .flatten()
        .collect()
}


pub async fn served(handler: Handler) -> Result<Served, Box<dyn Error>> {
    let pki = make_pki(SanType::IpAddress(loopback()))?;
    let fake = fake::start(Mode::Tls(pki.server), "p", handler).await?;
    let dir = tempdir()?;
    let password_file = dir.path().join("pg.pass");
    let ca_file = dir.path().join("ca.pem");
    write_secret(&password_file, "p")?;
    std::fs::write(&ca_file, &pki.ca_pem)?;
    let settings_text = format!(
        "host: 127.0.0.1\nport: {}\ndatabase: ostyr\nuser: ostyr\npassword_file: {}\nca_file: {}\nstatement_timeout_secs: {STATEMENT_TIMEOUT_SECS}\n",
        fake.port,
        password_file.display(),
        ca_file.display()
    );
    let settings_file = dir.path().join("pg.yaml");
    std::fs::write(&settings_file, settings_text)?;
    let log = genesis_log(sink());
    let context = ReloadContext {
        actor_id: "test".to_owned(),
        tenant: "acme".to_owned(),
        module: "remote-shell".to_owned(),
        target: settings_file.display().to_string(),
        origin: "test".to_owned(),
    };
    let engine = Arc::new(open_settings(settings_file, Box::new(move |entry| append(&log, entry)), context)?);
    Ok(Served { engine, fake, _dir: dir })
}


pub fn query_of(cursor: Option<&str>, limit: Option<&str>) -> ListQuery {
    ListQuery {
        cursor: cursor.map(str::to_owned),
        limit: limit.map(str::to_owned),
        ..ListQuery::default()
    }
}


pub fn identity() -> ApiIdentity {
    ApiIdentity {
        module: "remote-shell".to_owned(),
        tenant: "acme".to_owned(),
        generation: 0,
    }
}


#[tokio::test]
async fn the_backend_lists_and_reads_scoped_to_the_tenant_and_returns_the_permit() -> Result<(), Box<dyn Error>> {
    let mut served = served(session_handler(one_session)).await?;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let backend = pg_backend(Arc::clone(&served.engine), Arc::clone(&permits));
    let scope = tenant_scope("acme")?;
    let filter = ListFilter {
        asset: Some("host-1".to_owned()),
        requester: None,
        open_only: true,
    };
    let page = (backend.list)(scope.clone(), filter, None, PAGE).await?;
    assert_eq!((page.rows.len(), page.skipped), (1, 0));
    let row = page.rows.first().ok_or("no row")?;
    assert_eq!(row.recording_hash.as_deref(), Some(vec![1; HASH_LEN].as_slice()));
    assert_eq!(
        (row.opened_at, row.closed_at, row.recording_frames),
        (OPENED, Some(OPENED + 1), Some(FRAMES))
    );
    let found = (backend.get)(scope, "s-1".to_owned()).await?;
    assert_eq!(found.map(|stored| stored.session_id), Some("s-1".to_owned()));
    assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    let bound: Vec<String> = drain(&mut served.fake.statements)
        .into_iter()
        .filter(|entry| entry.starts_with("PARAMS"))
        .collect();
    assert_eq!(bound.len(), BOUND_STATEMENTS, "{bound:?}");
    assert!(bound.iter().all(|entry| entry.starts_with("PARAMS acme|")), "{bound:?}");
    assert!(bound.iter().any(|entry| entry == "PARAMS acme|s-1"), "{bound:?}");
    assert!(bound.iter().any(|entry| entry.starts_with("PARAMS acme|host-1||")), "{bound:?}");
    assert!(LIST_SQL.contains("tenant = $1") && LIST_AFTER_SQL.contains("tenant = $1") && SESSION_SQL.contains("tenant = $1"));
    Ok(())
}


#[tokio::test]
async fn a_store_error_is_reduced_and_returns_the_permit() -> Result<(), Box<dyn Error>> {
    let served = served(failing_handler(|| Reply::Error("42601"))).await?;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let backend = pg_backend(Arc::clone(&served.engine), Arc::clone(&permits));
    let scope = tenant_scope("acme")?;
    let listed = (backend.list)(scope.clone(), ListFilter::default(), None, PAGE).await;
    let found = (backend.get)(scope, "s-1".to_owned()).await;
    assert!(matches!(listed, Err(StoreError::Pg(PgError::Server { .. }))));
    assert!(matches!(found, Err(StoreError::Pg(PgError::Server { .. }))));
    assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    Ok(())
}


#[tokio::test]
async fn a_dropped_connection_fails_and_an_empty_pool_is_busy_before_any_connection() -> Result<(), Box<dyn Error>> {
    let mut served = served(failing_handler(|| Reply::Drop)).await?;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let backend = pg_backend(Arc::clone(&served.engine), Arc::clone(&permits));
    let scope = tenant_scope("acme")?;
    assert!(matches!(
        (backend.list)(scope.clone(), ListFilter::default(), None, PAGE).await,
        Err(StoreError::Pg(_))
    ));
    assert!(matches!((backend.get)(scope.clone(), "s-1".to_owned()).await, Err(StoreError::Pg(_))));
    assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    drain(&mut served.fake.passwords);
    let empty = pg_backend(Arc::clone(&served.engine), Arc::new(Semaphore::new(0)));
    let listed = (empty.list)(scope.clone(), ListFilter::default(), None, PAGE).await;
    let found = (empty.get)(scope, "s-1".to_owned()).await;
    assert!(matches!(listed, Err(StoreError::Lease(LeaseError::Busy))));
    assert!(matches!(found, Err(StoreError::Lease(LeaseError::Busy))));
    assert_eq!(drain(&mut served.fake.passwords).len(), 0);
    Ok(())
}


#[tokio::test]
async fn a_refused_request_opens_no_connection_and_a_good_one_opens_one() -> Result<(), Box<dyn Error>> {
    let mut served = served(session_handler(one_session)).await?;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let backend = pg_backend(Arc::clone(&served.engine), Arc::clone(&permits));
    let huge = "1".repeat(CURSOR_HUGE);
    let bad_queries = [
        query_of(Some("junk"), None),
        query_of(Some("100.-x"), None),
        query_of(Some(huge.as_str()), None),
        query_of(None, Some("0")),
        query_of(None, Some("201")),
        ListQuery {
            open: Some("1".to_owned()),
            ..ListQuery::default()
        },
        ListQuery {
            asset: Some("-bad".to_owned()),
            ..ListQuery::default()
        },
        ListQuery {
            requester: Some("a b".to_owned()),
            ..ListQuery::default()
        },
    ];
    for query in bad_queries {
        let response = list_flow(&identity(), &backend, Ok(query)).await;
        assert_eq!(response.status(), BAD_REQUEST);
    }
    assert_eq!(get_flow(&identity(), &backend, Some("-bad".to_owned())).await.status(), NOT_FOUND);
    assert_eq!(get_flow(&identity(), &backend, None).await.status(), NOT_FOUND);
    assert_eq!(drain(&mut served.fake.passwords).len(), 0);
    assert_eq!(drain(&mut served.fake.statements).len(), 0);
    assert_eq!(list_flow(&identity(), &backend, Ok(query_of(Some("100.s-1"), None))).await.status(), OK);
    assert_eq!(drain(&mut served.fake.passwords).len(), 1);
    assert_eq!(get_flow(&identity(), &backend, Some("s-1".to_owned())).await.status(), OK);
    assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    Ok(())
}


#[tokio::test]
async fn a_hostile_stored_row_is_refused_alone() -> Result<(), Box<dyn Error>> {
    let served = served(session_handler(two_sessions_one_hostile)).await?;
    let backend = pg_backend(Arc::clone(&served.engine), Arc::new(Semaphore::new(MAX_CONNECTIONS)));
    let page = (backend.list)(tenant_scope("acme")?, ListFilter::default(), None, PAGE).await?;
    assert_eq!((page.rows.len(), page.skipped), (1, 1));
    Ok(())
}


fn mixed_reply() -> Reply {
    Reply::Typed {
        parameters: vec![TEXT_OID; FORCED_PARAMS],
        columns: vec![INT8_OID, INT8_OID, BYTEA_OID, BYTEA_OID, TEXT_OID, TEXT_OID, BOOL_OID],
        rows: vec![vec![
            int8_cell(OPENED),
            Some(vec![0; BAD_INT8_LEN]),
            Some(BYTES.to_vec()),
            None,
            text("ok"),
            Some(BAD_UTF8.to_vec()),
            Some(vec![1]),
        ]],
    }
}


#[tokio::test]
async fn every_cell_kind_decodes_and_an_undecodable_one_is_unreadable() -> Result<(), Box<dyn Error>> {
    let served = served(failing_handler(mixed_reply)).await?;
    let client = connect_current(&served.engine).await?;
    let statement = Statement {
        sql: "SELECT a, b, c, d, e, f, g FROM remote_shell_sessions WHERE tenant = $1",
        params: Vec::new(),
    };
    let rows = pg_execute(&client, Duration::from_secs(STATEMENT_TIMEOUT_SECS), tenant_scope("acme")?, statement).await?;
    let row = rows.first().ok_or("no row")?;
    assert_eq!(row.first(), Some(&Cell::Int(OPENED)));
    assert_eq!(row.get(1), Some(&Cell::Unreadable));
    assert_eq!(row.get(IDX_BYTES), Some(&Cell::Bytes(BYTES.to_vec())));
    assert_eq!(row.get(IDX_NULL), Some(&Cell::Null));
    assert_eq!(row.get(IDX_TEXT), Some(&Cell::Text("ok".to_owned())));
    assert_eq!(row.get(IDX_BAD_TEXT), Some(&Cell::Unreadable));
    assert_eq!(row.get(IDX_BOOL), Some(&Cell::Unreadable));
    Ok(())
}


#[test]
fn each_parameter_kind_is_bound() -> Result<(), Box<dyn Error>> {
    let params = [Param::Int(1), Param::Text("t".to_owned()), Param::Bool(true), Param::Bytes(vec![1])];
    assert_eq!(bound(&params).len(), params.len());
    Ok(())
}


#[cfg(unix)]
const SECRET_MODE: u32 = 0o600;


#[cfg(unix)]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)?;
    std::fs::set_permissions(path.as_ref(), std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE))
}


#[cfg(not(unix))]
fn write_secret(path: impl AsRef<std::path::Path>, content: impl AsRef<[u8]>) -> std::io::Result<()> {
    std::fs::write(path.as_ref(), content)
}


const REQUEST_ID: &str = "0123456789abcdef0123456789abcdef";


const INT8_COUNT: usize = 4;


const CREATE_TEXT_PARAMS: usize = 6;


const CREATE_INT8_PARAMS: usize = 6;


const APPROVE_TEXT_PARAMS: usize = 4;


const REQUEST_ID_LEN: usize = 32;


const ACCESS_STATEMENTS: usize = 6;


const COMMAND_COLUMNS: usize = 10;


const CREATED_COLUMN: usize = 5;


const DIGEST: &str = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";


fn access_handler() -> Handler {
    Arc::new(|sql| {
        if is_create(sql) || is_deployment_create(sql) {
            Reply::Typed {
                parameters: [vec![TEXT_OID; CREATE_TEXT_PARAMS], vec![INT8_OID; CREATE_INT8_PARAMS]].concat(),
                columns: vec![TEXT_OID],
                rows: vec![vec![text("created")]],
            }
        } else if sql.contains("remote_shell_approval_record") {
            Reply::Typed {
                parameters: [vec![TEXT_OID; APPROVE_TEXT_PARAMS], vec![INT8_OID; INT8_COUNT]].concat(),
                columns: vec![TEXT_OID],
                rows: vec![vec![text(REQUEST_ID)]],
            }
        } else if sql == PENDING_COMMAND_SQL {
            Reply::Typed {
                parameters: vec![TEXT_OID, INT8_OID, INT8_OID, INT8_OID, TEXT_OID, INT8_OID],
                columns: vec![TEXT_OID; COMMAND_COLUMNS]
                    .into_iter()
                    .enumerate()
                    .map(|(index, oid)| if index == CREATED_COLUMN { INT8_OID } else { oid })
                    .collect(),
                rows: vec![vec![
                    text(REQUEST_ID),
                    text("command"),
                    text("alice"),
                    text("host-1"),
                    text("INC-1"),
                    int8_cell(OPENED),
                    text("pending"),
                    text("update"),
                    text(DIGEST),
                    text("update version=2"),
                ]],
            }
        } else if sql.contains("FROM remote_shell_requests") {
            let parameters = if sql == READ_SQL {
                vec![TEXT_OID, TEXT_OID]
            } else {
                vec![TEXT_OID, TEXT_OID, INT8_OID, INT8_OID, INT8_OID, TEXT_OID, INT8_OID]
            };
            Reply::Typed {
                parameters,
                columns: vec![TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID, TEXT_OID, INT8_OID, TEXT_OID],
                rows: vec![vec![
                    text(REQUEST_ID),
                    text("shell"),
                    text("alice"),
                    text("host-1"),
                    text("INC-1"),
                    int8_cell(OPENED),
                    text("pending"),
                ]],
            }
        } else {
            Reply::Done
        }
    })
}


fn new_access() -> NewAccess {
    NewAccess {
        requester: "alice".to_owned(),
        kind: RequestKind::Shell,
        asset: "host-1".to_owned(),
        ticket: "INC-1".to_owned(),
    }
}


fn new_deployment() -> NewDeployment {
    NewDeployment {
        requester: "alice".to_owned(),
        deployment: "firefox-esr".to_owned(),
        digest: DIGEST.to_owned(),
    }
}


fn approve_input() -> ApproveInput {
    ApproveInput {
        request_id: REQUEST_ID.to_owned(),
        kind: AccessKind::Shell,
        approver: "bob".to_owned(),
    }
}


fn pending_input() -> PendingInput {
    PendingInput {
        kind: RequestKind::Shell,
        caller: "bob".to_owned(),
    }
}


#[tokio::test]
async fn the_access_backend_creates_approves_and_lists_scoped_to_the_tenant_and_returns_the_permit() -> Result<(), Box<dyn Error>> {
    let mut served = served(access_handler()).await?;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let backend = pg_access_backend(Arc::clone(&served.engine), Arc::clone(&permits));
    let scope = tenant_scope("acme")?;
    let created = (backend.create)(scope.clone(), new_access(), OPENED).await?;
    assert_eq!((created.request_id.len(), created.created_at), (REQUEST_ID_LEN, OPENED));
    let deployment = (backend.create_deployment)(scope.clone(), new_deployment(), OPENED).await?;
    assert_eq!((deployment.request_id.len(), deployment.created_at), (REQUEST_ID_LEN, OPENED));
    let approval = (backend.approve)(scope.clone(), approve_input(), OPENED).await?;
    assert_eq!(
        (approval.approver.as_str(), approval.tenant.as_str(), approval.approved_at),
        ("bob", "acme", OPENED)
    );
    let page = (backend.pending)(scope, pending_input(), OPENED).await?;
    assert_eq!((page.rows.len(), page.skipped, page.truncated), (1, 0, false));
    let commands = (backend.command_pending)(tenant_scope("acme")?, "bob".to_owned(), OPENED).await?;
    assert_eq!((commands.rows.len(), commands.skipped, commands.truncated), (1, 0, false));
    assert_eq!(commands.rows.first().map(|row| row.summary.as_str()), Some("update version=2"));
    let found = (backend.read)(tenant_scope("acme")?, REQUEST_ID.to_owned()).await?.ok_or("no row")?;
    assert_eq!((found.request_id.as_str(), found.requester.as_str()), (REQUEST_ID, "alice"));
    assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    let bound: Vec<String> = drain(&mut served.fake.statements)
        .into_iter()
        .filter(|entry| entry.starts_with("PARAMS"))
        .collect();
    assert_eq!(bound.len(), ACCESS_STATEMENTS, "{bound:?}");
    assert!(bound.iter().all(|entry| entry.starts_with("PARAMS acme|")), "{bound:?}");
    let deployment_params = format!("PARAMS acme|{}|alice|firefox-esr|deployment|{DIGEST}", deployment.request_id);
    assert!(bound.iter().any(|entry| entry.starts_with(&deployment_params)), "{bound:?}");
    assert!(
        bound
            .iter()
            .any(|entry| entry.starts_with("PARAMS acme|shell|") && entry.contains("|bob|")),
        "{bound:?}"
    );
    Ok(())
}


#[tokio::test]
async fn an_access_store_error_is_reduced_and_returns_the_permit() -> Result<(), Box<dyn Error>> {
    let served = served(failing_handler(|| Reply::Error("42601"))).await?;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let backend = pg_access_backend(Arc::clone(&served.engine), Arc::clone(&permits));
    let scope = tenant_scope("acme")?;
    assert!(matches!(
        (backend.create)(scope.clone(), new_access(), OPENED).await,
        Err(RequestError::Store(StoreError::Pg(PgError::Server { .. })))
    ));
    assert!(matches!(
        (backend.create_deployment)(scope.clone(), new_deployment(), OPENED).await,
        Err(RequestError::Store(StoreError::Pg(PgError::Server { .. })))
    ));
    assert!(matches!(
        (backend.approve)(scope.clone(), approve_input(), OPENED).await,
        Err(ApprovalError::Store(StoreError::Pg(PgError::Server { .. })))
    ));
    assert!(matches!(
        (backend.pending)(scope.clone(), pending_input(), OPENED).await,
        Err(RequestError::Store(StoreError::Pg(PgError::Server { .. })))
    ));
    assert!(matches!(
        (backend.command_pending)(scope.clone(), "bob".to_owned(), OPENED).await,
        Err(RequestError::Store(StoreError::Pg(PgError::Server { .. })))
    ));
    assert!(matches!(
        (backend.read)(scope, REQUEST_ID.to_owned()).await,
        Err(RequestError::Store(StoreError::Pg(PgError::Server { .. })))
    ));
    assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    Ok(())
}


#[tokio::test]
async fn a_held_pool_is_busy_before_any_connection_and_serves_again_once_released() -> Result<(), Box<dyn Error>> {
    let mut served = served(access_handler()).await?;
    let permits = Arc::new(Semaphore::new(1));
    let backend = pg_access_backend(Arc::clone(&served.engine), Arc::clone(&permits));
    let scope = tenant_scope("acme")?;
    let held = Arc::clone(&permits).acquire_owned().await?;
    assert!(matches!(
        (backend.create)(scope.clone(), new_access(), OPENED).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.create_deployment)(scope.clone(), new_deployment(), OPENED).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.approve)(scope.clone(), approve_input(), OPENED).await,
        Err(ApprovalError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.pending)(scope.clone(), pending_input(), OPENED).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.command_pending)(scope.clone(), "bob".to_owned(), OPENED).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.read)(scope.clone(), REQUEST_ID.to_owned()).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert_eq!(drain(&mut served.fake.passwords).len(), 0);
    drop(held);
    assert!((backend.create)(scope, new_access(), OPENED).await.is_ok());
    assert_eq!(permits.available_permits(), 1);
    Ok(())
}


const HANG_GUARD_SECS: u64 = 30;


const HELD_PENDING: u8 = 2;


const HELD_COMMAND_PENDING: u8 = 3;


const HELD_DEPLOYMENT: u8 = 4;


fn is_create(sql: &str) -> bool {
    sql.contains("remote_shell_request_create")
}


fn is_deployment_create(sql: &str) -> bool {
    sql.contains("remote_shell_deployment_request_create")
}


fn is_approve(sql: &str) -> bool {
    sql.contains("remote_shell_approval_record")
}


fn is_pending(sql: &str) -> bool {
    sql.contains("FROM remote_shell_requests") && !is_create(sql) && !is_approve(sql) && !is_command_pending(sql)
}


fn is_command_pending(sql: &str) -> bool {
    sql == PENDING_COMMAND_SQL
}


fn holding_handler(holds: fn(&str) -> bool, entered: std::sync::mpsc::Sender<()>, release_rx: std::sync::mpsc::Receiver<()>) -> Handler {
    let inner = access_handler();
    let release = std::sync::Mutex::new(release_rx);
    let first = std::sync::atomic::AtomicBool::new(true);
    Arc::new(move |sql| {
        if holds(sql) && first.swap(false, std::sync::atomic::Ordering::SeqCst) {
            if entered.send(()).is_err() {
                tracing::debug!("the test stopped listening");
            }
            if let Ok(guard) = release.lock() {
                if guard.recv_timeout(Duration::from_secs(HANG_GUARD_SECS)).is_err() {
                    tracing::debug!("the hold was never released");
                }
            }
        }
        inner(sql)
    })
}


async fn busy_while_held(holds: fn(&str) -> bool, held_call: u8) -> Result<(), Box<dyn Error>> {
    let (entered_tx, entered_rx) = std::sync::mpsc::channel();
    let (release_tx, release_rx) = std::sync::mpsc::channel();
    let served = served(holding_handler(holds, entered_tx, release_rx)).await?;
    let permits = Arc::new(Semaphore::new(1));
    let backend = Arc::new(pg_access_backend(Arc::clone(&served.engine), Arc::clone(&permits)));
    let scope = tenant_scope("acme")?;
    let running = {
        let task_backend = Arc::clone(&backend);
        let task_scope = scope.clone();
        tokio::spawn(async move {
            match held_call {
                0 => (task_backend.create)(task_scope, new_access(), OPENED)
                    .await
                    .map(|_created| ())
                    .map_err(|error| error.to_string()),
                1 => (task_backend.approve)(task_scope, approve_input(), OPENED)
                    .await
                    .map(|_approval| ())
                    .map_err(|error| error.to_string()),
                HELD_DEPLOYMENT => (task_backend.create_deployment)(task_scope, new_deployment(), OPENED)
                    .await
                    .map(|_created| ())
                    .map_err(|error| error.to_string()),
                HELD_COMMAND_PENDING => (task_backend.command_pending)(task_scope, "bob".to_owned(), OPENED)
                    .await
                    .map(|_page| ())
                    .map_err(|error| error.to_string()),
                _ => (task_backend.pending)(task_scope, pending_input(), OPENED)
                    .await
                    .map(|_page| ())
                    .map_err(|error| error.to_string()),
            }
        })
    };
    tokio::task::spawn_blocking(move || entered_rx.recv_timeout(Duration::from_secs(HANG_GUARD_SECS))).await??;
    assert!(matches!(
        (backend.create)(scope.clone(), new_access(), OPENED).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.create_deployment)(scope.clone(), new_deployment(), OPENED).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.approve)(scope.clone(), approve_input(), OPENED).await,
        Err(ApprovalError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.pending)(scope.clone(), pending_input(), OPENED).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert!(matches!(
        (backend.command_pending)(scope.clone(), "bob".to_owned(), OPENED).await,
        Err(RequestError::Store(StoreError::Lease(LeaseError::Busy)))
    ));
    assert_eq!(permits.available_permits(), 0);
    release_tx.send(())?;
    assert_eq!(running.await?, Ok(()));
    assert_eq!(permits.available_permits(), 1);
    assert!((backend.create)(scope.clone(), new_access(), OPENED).await.is_ok());
    assert!((backend.create_deployment)(scope.clone(), new_deployment(), OPENED).await.is_ok());
    assert!((backend.approve)(scope.clone(), approve_input(), OPENED).await.is_ok());
    assert!((backend.pending)(scope.clone(), pending_input(), OPENED).await.is_ok());
    assert!((backend.command_pending)(scope, "bob".to_owned(), OPENED).await.is_ok());
    assert_eq!(permits.available_permits(), 1);
    Ok(())
}


#[tokio::test(flavor = "multi_thread")]
async fn a_create_held_inside_the_pool_makes_every_other_call_busy_until_it_ends() -> Result<(), Box<dyn Error>> {
    busy_while_held(is_create, 0).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_deployment_create_held_inside_the_pool_makes_every_other_call_busy_until_it_ends() -> Result<(), Box<dyn Error>> {
    busy_while_held(is_deployment_create, HELD_DEPLOYMENT).await
}


#[tokio::test(flavor = "multi_thread")]
async fn an_approve_held_inside_the_pool_makes_every_other_call_busy_until_it_ends() -> Result<(), Box<dyn Error>> {
    busy_while_held(is_approve, 1).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_pending_list_held_inside_the_pool_makes_every_other_call_busy_until_it_ends() -> Result<(), Box<dyn Error>> {
    busy_while_held(is_pending, HELD_PENDING).await
}


#[tokio::test(flavor = "multi_thread")]
async fn a_command_pending_list_held_inside_the_pool_makes_every_other_call_busy_until_it_ends() -> Result<(), Box<dyn Error>> {
    busy_while_held(is_command_pending, HELD_COMMAND_PENDING).await
}


#[tokio::test]
async fn the_store_fn_leases_per_statement_and_a_full_pool_is_busy_before_any_connection() -> Result<(), Box<dyn Error>> {
    let mut served = served(session_handler(one_session)).await?;
    let permits = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let store = pg_store_fn(&served.engine, &permits);
    let statement = Statement {
        sql: SESSION_SQL,
        params: vec![Param::Text("s-1".to_owned())],
    };
    let rows = store(tenant_scope("acme")?, statement.clone()).await?;
    assert_eq!(rows.len(), 1);
    assert_eq!(permits.available_permits(), MAX_CONNECTIONS);
    let bound: Vec<String> = drain(&mut served.fake.statements)
        .into_iter()
        .filter(|entry| entry.starts_with("PARAMS"))
        .collect();
    assert_eq!(bound, vec!["PARAMS acme|s-1".to_owned()]);
    drain(&mut served.fake.passwords);
    let empty = pg_store_fn(&served.engine, &Arc::new(Semaphore::new(0)));
    assert!(matches!(
        empty(tenant_scope("acme")?, statement).await,
        Err(StoreError::Lease(LeaseError::Busy))
    ));
    assert_eq!(drain(&mut served.fake.passwords).len(), 0);
    Ok(())
}
