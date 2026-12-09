#![cfg(unix)]


use crate::stand_in::{reply, spawn_stand_in, Hold, Reply, Seen, SERVER_NAME};
use crate::types::TestResult;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::error::Error;
use std::fs;
use std::io::Write;
use std::sync::mpsc::channel;
use std::sync::{Arc, LazyLock, Mutex};
use std::thread::{sleep, spawn};
use std::time::Duration;
use tempfile::tempdir;
use tracing::dispatcher::Dispatch;
use virt_inventory::error::{FetchError, VsphereReadOnlyError};
use virt_inventory::inventory::Inventory;
use virt_inventory::limits::{
    Limits, MAX_ENTITY_ROLES, MAX_ROLE_GRANTS, MAX_ROLE_PRIVILEGES, MAX_VIEW_BODY_BYTES, MAX_VSPHERE_ENTITIES, MAX_VSPHERE_PAGES, MAX_VSPHERE_ROLES,
};
use virt_inventory::readonly::MAX_REPORTED;
use virt_inventory::vsphere_entities::{absorb_object, absorb_page, Entities};
use virt_inventory::vsphere_fetch::{fetch_vsphere_inventory, DropDeadlines, VsphereSettings};
use virt_inventory::vsphere_roles::{judge, parse_roles, Role};


const USER: &str = "svc-ostyr@vsphere.local";


const VI_ID: &str = "vi-0f1e2d3c.4b5a_6978-8796";


const AUTOMATION_ID: &str = "0a1b2c3d.4e5f_6a7b-8c9d";


const OK: u16 = 200;


const CREATED: u16 = 201;


const NO_CONTENT: u16 = 204;


const STATUS_ERROR: u16 = 500;


const STATUS_REDIRECT: u16 = 302;


const STATUS_NOT_FOUND: u16 = 404;


const TIMEOUT_MS: u64 = 60_000;


const DROP_HANG_GUARD: Duration = Duration::from_secs(60);


const PRODUCTION_DROP_SECONDS: u64 = 5;


const OVER_PRODUCTION_DROP: Duration = Duration::from_secs(6);


const SECRET_MODE: u32 = 0o600;


const SMALL_CAP: u64 = 1_024;


const OVER_SMALL_CAP: usize = 2_000;


const OVER_VIEW_BODY: usize = 5_000;


const ROLE_READ_ONLY: i32 = -2;


const ROLE_ADMIN: i32 = -1;


const ROLE_WRITER: i32 = 7;


const ROLE_VIEWER: i32 = 5;


const ROLE_UNKNOWN: i32 = 99;


const PAGE_TOKEN: &str = "token-1";


const MARKER: &str = "MARKER-7f3a91";


const SERVICE_CONTENT: &[u8] = include_bytes!("../fixtures/vi-service-content.json");


const SERVICE_LINE: &str = "GET /sdk/vim25/8.0.1.0/ServiceInstance/ServiceInstance/content HTTP/1.1";


const LOGIN_LINE: &str = "POST /sdk/vim25/8.0.1.0/SessionManager/SessionManager/Login HTTP/1.1";


const VIEW_LINE: &str = "POST /sdk/vim25/8.0.1.0/ViewManager/ViewManager/CreateContainerView HTTP/1.1";


const RETRIEVE_LINE: &str = "POST /sdk/vim25/8.0.1.0/PropertyCollector/propertyCollector/RetrievePropertiesEx HTTP/1.1";


const CONTINUE_LINE: &str = "POST /sdk/vim25/8.0.1.0/PropertyCollector/propertyCollector/ContinueRetrievePropertiesEx HTTP/1.1";


const ROLES_LINE: &str = "GET /sdk/vim25/8.0.1.0/AuthorizationManager/AuthorizationManager/roleList HTTP/1.1";


const DESTROY_LINE: &str = "POST /sdk/vim25/8.0.1.0/ContainerView/view%5B1%5D/DestroyView HTTP/1.1";


const LOGOUT_LINE: &str = "POST /sdk/vim25/8.0.1.0/SessionManager/SessionManager/Logout HTTP/1.1";


const AUTOMATION_LINE: &str = "POST /api/session HTTP/1.1";


const ALLOWED_HEADERS: [&str; 7] = [
    "host",
    "accept",
    "accept-encoding",
    "user-agent",
    "content-length",
    "content-type",
    "vmware-api-session-id",
];


static ANCHOR: LazyLock<Dispatch> = LazyLock::new(|| Dispatch::new(tracing_subscriber::fmt().with_writer(std::io::sink).finish()));


struct Capture(Arc<Mutex<Vec<u8>>>);


impl Write for Capture {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        self.0.lock().map_err(|_| std::io::Error::other("poisoned"))?.extend_from_slice(bytes);
        Ok(bytes.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}


struct Shipped {
    outcome: Result<Inventory, FetchError>,
    seen: Vec<Seen>,
}


fn vi_login_reply() -> Reply {
    Reply {
        extra: "vmware-api-session-id: vi-0f1e2d3c.4b5a_6978-8796\r\n",
        ..reply(OK, b"{\"_typeName\":\"UserSession\"}")
    }
}


fn view_body() -> Vec<u8> {
    json!({"_typeName": "ManagedObjectReference", "type": "ContainerView", "value": "view[1]"})
        .to_string()
        .into_bytes()
}


fn flow(middle: Vec<Reply>) -> Vec<Reply> {
    let mut replies = vec![reply(OK, SERVICE_CONTENT), vi_login_reply(), reply(OK, &view_body())];
    replies.extend(middle);
    replies.push(reply(NO_CONTENT, b""));
    replies.push(reply(NO_CONTENT, b""));
    replies
}


fn run_with(replies: Vec<Reply>, limits: Limits) -> Result<Shipped, Box<dyn Error>> {
    let stand_in = spawn_stand_in(replies)?;
    let directory = tempdir()?;
    fs::write(directory.path().join("ca.pem"), &stand_in.ca_pem)?;
    fs::write(directory.path().join("password"), "p@ss w0rd\n")?;
    fs::set_permissions(
        directory.path().join("password"),
        std::os::unix::fs::PermissionsExt::from_mode(SECRET_MODE),
    )?;
    let settings = VsphereSettings {
        api_url: format!("https://{SERVER_NAME}:{}", stand_in.port),
        ca_file: directory.path().join("ca.pem"),
        username: USER.to_owned(),
        password_file: directory.path().join("password"),
        tenant: "acme".to_owned(),
        cluster: "vc-1".to_owned(),
        timeout_ms: TIMEOUT_MS,
        limits,
        drop_deadlines: DropDeadlines {
            destroy_view: DROP_HANG_GUARD,
            logout: DROP_HANG_GUARD,
        },
    };
    let outcome = fetch_vsphere_inventory(&settings);
    let seen = stand_in.seen.join().map_err(|_| "stand-in panicked")??;
    Ok(Shipped { outcome, seen })
}


fn lines(seen: &[Seen]) -> Vec<&str> {
    seen.iter().map(|entry| entry.request_line.as_str()).collect()
}


fn refusal(outcome: Result<Inventory, FetchError>) -> Result<FetchError, Box<dyn Error>> {
    outcome.err().ok_or_else(|| "an inventory was returned".into())
}


fn verdict(error: FetchError) -> Result<VsphereReadOnlyError, Box<dyn Error>> {
    match error {
        FetchError::VsphereReadOnly(inner) => Ok(inner),
        other => Err(format!("not a verdict: {other:?}").into()),
    }
}


fn expected(middle: &[&'static str]) -> Vec<&'static str> {
    let mut all = vec![SERVICE_LINE, LOGIN_LINE, VIEW_LINE];
    all.extend(middle);
    all.push(DESTROY_LINE);
    all.push(LOGOUT_LINE);
    all
}


fn object(moid: &str, roles: &[i32]) -> Value {
    json!({
        "obj": {"_typeName": "ManagedObjectReference", "type": "VirtualMachine", "value": moid},
        "propSet": [{"name": "effectiveRole", "val": {"_typeName": "ArrayOfInt", "_value": roles}}],
        "missingSet": [],
    })
}


fn page_of(objects: &[Value], token: Option<&str>) -> Vec<u8> {
    json!({"objects": objects, "token": token}).to_string().into_bytes()
}


fn role(id: i32, privileges: &[&str]) -> Value {
    json!({"roleId": id, "system": true, "name": "role", "label": "Role", "summary": "role", "privilege": privileges})
}


fn read_only_role() -> Value {
    role(ROLE_READ_ONLY, &["System.Anonymous", "System.View", "System.Read"])
}


fn roles_body(roles: &[Value]) -> Vec<u8> {
    Value::Array(roles.to_vec()).to_string().into_bytes()
}


fn judged(page: &[Value], roles: &[Value]) -> Result<VsphereReadOnlyError, Box<dyn Error>> {
    let Shipped { outcome, seen } = run_with(
        flow(vec![reply(OK, &page_of(page, None)), reply(OK, &roles_body(roles))]),
        Limits::default(),
    )?;
    assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE, ROLES_LINE]));
    verdict(refusal(outcome)?)
}


fn header_names(entry: &Seen) -> Vec<String> {
    entry
        .headers
        .iter()
        .filter_map(|line| line.split_once(':').map(|(name, _)| name.to_ascii_lowercase()))
        .collect()
}


fn body_json(seen: &[Seen], index: usize) -> Result<Value, Box<dyn Error>> {
    Ok(serde_json::from_slice(&seen.get(index).ok_or("no such request")?.body)?)
}


const CREATE_VIEW_AT: usize = 2;


const RETRIEVE_AT: usize = 3;


const VI_REQUESTS: usize = 4;


const EXTRA_NAMES: usize = 6;


const EXTRA_PRIVILEGES: usize = 2;


#[test]
fn a_read_only_account_is_accepted_and_only_then_the_automation_session_opens() -> TestResult {
    let page = page_of(
        &[
            object("group-d1", &[ROLE_READ_ONLY]),
            object("vm-1", &[ROLE_READ_ONLY, ROLE_VIEWER]),
            object("vm-2", &[]),
        ],
        None,
    );
    let mut replies = flow(vec![
        reply(OK, &page),
        reply(OK, &roles_body(&[read_only_role(), role(ROLE_VIEWER, &["System.View", "System.Read"])])),
    ]);
    replies.extend([
        reply(CREATED, format!("\"{AUTOMATION_ID}\"").as_bytes()),
        reply(OK, b"[]"),
        reply(OK, b"[]"),
        reply(NO_CONTENT, b""),
    ]);
    let Shipped { outcome, seen } = run_with(replies, Limits::default())?;
    outcome?;
    let mut expected_lines = expected(&[RETRIEVE_LINE, ROLES_LINE]);
    expected_lines.extend([
        AUTOMATION_LINE,
        "GET /api/vcenter/vm HTTP/1.1",
        "GET /api/vcenter/host HTTP/1.1",
        "DELETE /api/session HTTP/1.1",
    ]);
    assert_eq!(lines(&seen), expected_lines);
    seen.iter().skip(CREATE_VIEW_AT).take(VI_REQUESTS).try_for_each(|entry| -> TestResult {
        assert_eq!(entry.credential.as_deref(), Some(VI_ID), "{}", entry.request_line);
        header_names(entry)
            .iter()
            .for_each(|name| assert!(ALLOWED_HEADERS.contains(&name.as_str()), "{} sent {name}", entry.request_line));
        Ok(())
    })?;
    let view = body_json(&seen, CREATE_VIEW_AT)?;
    assert_eq!(
        view,
        json!({"container": {"type": "Folder", "value": "group-d1"}, "type": ["ManagedEntity"], "recursive": true})
    );
    let retrieve = body_json(&seen, RETRIEVE_AT)?;
    let specs = retrieve.pointer("/specSet/0/objectSet").and_then(Value::as_array).ok_or("no objectSet")?;
    assert_eq!(specs.len(), TWO);
    assert_eq!(specs.first().and_then(|spec| spec.pointer("/obj/value")), Some(&json!("view[1]")));
    assert_eq!(specs.first().and_then(|spec| spec.get("skip")), Some(&json!(true)));
    assert_eq!(specs.first().and_then(|spec| spec.pointer("/selectSet/0/path")), Some(&json!("view")));
    assert_eq!(specs.get(1).and_then(|spec| spec.pointer("/obj/value")), Some(&json!("group-d1")));
    assert_eq!(specs.get(1).and_then(|spec| spec.pointer("/obj/type")), Some(&json!("Folder")));
    assert_eq!(retrieve.pointer("/specSet/0/propSet/0/pathSet"), Some(&json!(["effectiveRole"])));
    assert_eq!(retrieve.pointer("/options/maxObjects"), Some(&json!(MAX_PAGE_OBJECTS)));
    Ok(())
}


const TWO: usize = 2;


const MAX_PAGE_OBJECTS: usize = 1_000;


#[test]
fn a_write_role_on_a_child_or_only_on_the_root_is_refused_by_privileges() -> TestResult {
    let writer = role(ROLE_WRITER, &["System.View", "System.Read", "VirtualMachine.Interact.PowerOn"]);
    let on_child = judged(
        &[object("group-d1", &[ROLE_READ_ONLY]), object("vm-9", &[ROLE_WRITER])],
        &[read_only_role(), writer.clone()],
    )?;
    assert_eq!(
        on_child,
        VsphereReadOnlyError::HasWriteRights {
            privileges: vec!["VirtualMachine.Interact.PowerOn".to_owned()],
            entity: "vm-9".to_owned(),
            omitted: 0
        }
    );
    let on_root = judged(&[object("group-d1", &[ROLE_WRITER])], &[writer])?;
    assert!(matches!(on_root, VsphereReadOnlyError::HasWriteRights { ref entity, .. } if entity == "group-d1"));
    Ok(())
}


#[test]
fn an_unknown_unproven_or_absent_role_is_refused() -> TestResult {
    let root = object("group-d1", &[ROLE_READ_ONLY]);
    assert_eq!(
        judged(&[root.clone(), object("vm-1", &[ROLE_UNKNOWN])], &[read_only_role()])?,
        VsphereReadOnlyError::UnknownRole
    );
    assert_eq!(
        judged(&[root.clone(), object("vm-1", &[ROLE_ADMIN])], &[read_only_role(), role(ROLE_ADMIN, &[])])?,
        VsphereReadOnlyError::UnprovenRole
    );
    let without_privilege = json!({"roleId": ROLE_ADMIN, "name": "Admin"});
    assert_eq!(
        judged(&[root.clone(), object("vm-1", &[ROLE_ADMIN])], &[read_only_role(), without_privilege])?,
        VsphereReadOnlyError::UnprovenRole
    );
    assert_eq!(
        judged(
            &[root.clone(), object("vm-1", &[ROLE_ADMIN])],
            &[read_only_role(), role(ROLE_ADMIN, &["System.View"])]
        )?,
        VsphereReadOnlyError::UnprovenRole
    );
    assert_eq!(
        judged(
            &[root.clone(), object("vm-1", &[ROLE_ADMIN])],
            &[read_only_role(), role(ROLE_ADMIN, &["System.Anonymous", "System.Read"])]
        )?,
        VsphereReadOnlyError::UnprovenRole
    );
    assert_eq!(judged(&[object("group-d1", &[])], &[read_only_role()])?, VsphereReadOnlyError::NoRights);
    Ok(())
}


#[test]
fn an_answer_that_leaves_the_root_folder_out_is_refused_before_the_role_list() -> TestResult {
    let admin_on_root_only_hidden = [object("vm-1", &[ROLE_READ_ONLY]), object("vm-2", &[ROLE_READ_ONLY])];
    [Vec::new(), admin_on_root_only_hidden.to_vec()]
        .iter()
        .try_for_each(|objects| -> TestResult {
            let Shipped { outcome, seen } = run_with(flow(vec![reply(OK, &page_of(objects, None))]), Limits::default())?;
            assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE]));
            assert_eq!(verdict(refusal(outcome)?)?, VsphereReadOnlyError::RootNotAnswered);
            Ok(())
        })
}


#[test]
fn a_role_id_listed_twice_is_refused_whatever_its_order() -> TestResult {
    let admin = role(ROLE_READ_ONLY, &["System.View", "System.Read", "Global.Settings"]);
    let page = [object("group-d1", &[ROLE_READ_ONLY])];
    assert_eq!(judged(&page, &[read_only_role(), admin.clone()])?, VsphereReadOnlyError::DuplicateRole);
    assert_eq!(judged(&page, &[admin, read_only_role()])?, VsphereReadOnlyError::DuplicateRole);
    Ok(())
}


fn entity(obj: Value, prop_set: Value, missing: Value) -> Value {
    json!({"obj": obj, "propSet": prop_set, "missingSet": missing})
}


fn property(name: &str, type_name: &str, value: Value) -> Value {
    json!({"name": name, "val": {"_typeName": type_name, "_value": value}})
}


fn unreadable_entity_bodies() -> Vec<Value> {
    let obj = json!({"type": "VirtualMachine", "value": "vm-1"});
    let good = property("effectiveRole", "ArrayOfInt", json!([ROLE_READ_ONLY]));
    vec![
        entity(obj.clone(), json!([good.clone()]), json!([{"id": "x"}])),
        entity(obj.clone(), json!([property("parent", "ArrayOfInt", json!([]))]), json!([])),
        entity(obj.clone(), json!([property("effectiveRole", "ArrayOfString", json!([]))]), json!([])),
        entity(obj.clone(), json!([good.clone(), good.clone()]), json!([])),
        entity(obj.clone(), json!([]), json!([])),
        entity(obj.clone(), json!([{"name": "effectiveRole"}]), json!([])),
        entity(obj.clone(), json!([property("effectiveRole", "ArrayOfInt", json!(["a"]))]), json!([])),
        json!({"propSet": [good]}),
        json!(ROLE_WRITER),
    ]
}


#[test]
fn an_entity_that_is_not_one_effective_role_answer_is_unreadable() -> TestResult {
    unreadable_entity_bodies().iter().try_for_each(|bad| -> TestResult {
        let Shipped { outcome, seen } = run_with(flow(vec![reply(OK, &page_of(std::slice::from_ref(bad), None))]), Limits::default())?;
        assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE]), "{bad}");
        assert_eq!(verdict(refusal(outcome)?)?, VsphereReadOnlyError::UnreadableEntity, "{bad}");
        Ok(())
    })
}


#[test]
fn a_page_that_is_not_a_page_and_a_hostile_moid_are_refused() -> TestResult {
    let bodies: Vec<(&[u8], VsphereReadOnlyError)> = vec![
        (b"null", VsphereReadOnlyError::UnreadableAnswer),
        (b"{\"objects\":5}", VsphereReadOnlyError::UnreadableAnswer),
        (b"{\"objects\":[],\"token\":5}", VsphereReadOnlyError::UnreadableAnswer),
        (b"<html>", VsphereReadOnlyError::UnreadableAnswer),
    ];
    bodies.iter().try_for_each(|(body, error)| -> TestResult {
        let Shipped { outcome, seen } = run_with(flow(vec![reply(OK, body)]), Limits::default())?;
        assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE]));
        assert_eq!(&verdict(refusal(outcome)?)?, error);
        Ok(())
    })?;
    ["../x", "..", "a/b", "a?b", "", "a b"].iter().try_for_each(|moid| -> TestResult {
        let Shipped { outcome, .. } = run_with(
            flow(vec![reply(OK, &page_of(&[object(moid, &[ROLE_READ_ONLY])], None))]),
            Limits::default(),
        )?;
        assert_eq!(verdict(refusal(outcome)?)?, VsphereReadOnlyError::BadReference, "{moid:?}");
        Ok(())
    })
}


#[test]
fn an_entity_answered_twice_is_refused_in_one_page_and_across_pages() -> TestResult {
    let twice = [object("vm-1", &[ROLE_READ_ONLY]), object("vm-1", &[ROLE_READ_ONLY])];
    let Shipped { outcome, .. } = run_with(flow(vec![reply(OK, &page_of(&twice, None))]), Limits::default())?;
    assert_eq!(verdict(refusal(outcome)?)?, VsphereReadOnlyError::DuplicateEntity);
    let once = [object("vm-1", &[ROLE_READ_ONLY])];
    let Shipped { outcome: across, seen } = run_with(
        flow(vec![reply(OK, &page_of(&once, Some(PAGE_TOKEN))), reply(OK, &page_of(&once, None))]),
        Limits::default(),
    )?;
    assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE, CONTINUE_LINE]));
    assert_eq!(verdict(refusal(across)?)?, VsphereReadOnlyError::DuplicateEntity);
    assert_eq!(body_json(&seen, RETRIEVE_AT + 1)?, json!({"token": PAGE_TOKEN}));
    Ok(())
}


#[test]
fn a_continued_listing_is_read_to_its_end_and_judged_as_a_whole() -> TestResult {
    let first = [object("group-d1", &[ROLE_READ_ONLY])];
    let second = [object("vm-3", &[ROLE_WRITER])];
    let writer = role(ROLE_WRITER, &["System.View", "System.Read", "Folder.Delete"]);
    let Shipped { outcome, seen } = run_with(
        flow(vec![
            reply(OK, &page_of(&first, Some(PAGE_TOKEN))),
            reply(OK, &page_of(&second, None)),
            reply(OK, &roles_body(&[read_only_role(), writer])),
        ]),
        Limits::default(),
    )?;
    assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE, CONTINUE_LINE, ROLES_LINE]));
    assert!(matches!(verdict(refusal(outcome)?)?, VsphereReadOnlyError::HasWriteRights { entity, .. } if entity == "vm-3"));
    Ok(())
}


#[test]
fn a_listing_that_never_ends_is_cut_at_the_page_cap_exactly() -> TestResult {
    let endless = page_of(&[], Some(PAGE_TOKEN));
    let replies = flow((0..MAX_VSPHERE_PAGES).map(|_| reply(OK, &endless)).collect());
    let Shipped { outcome, seen } = run_with(replies, Limits::default())?;
    assert_eq!(verdict(refusal(outcome)?)?, VsphereReadOnlyError::TooManyPages { max: MAX_VSPHERE_PAGES });
    let retrievals = lines(&seen).iter().filter(|line| **line == RETRIEVE_LINE).count();
    let continuations = lines(&seen).iter().filter(|line| **line == CONTINUE_LINE).count();
    assert_eq!((retrievals, continuations), (1, MAX_VSPHERE_PAGES - 1));
    assert_eq!(lines(&seen).last(), Some(&LOGOUT_LINE));
    assert!(lines(&seen).iter().all(|line| *line != ROLES_LINE && *line != AUTOMATION_LINE));
    Ok(())
}


#[test]
fn a_page_over_the_entity_cap_is_refused_before_anything_is_read() -> TestResult {
    let body = format!("{{\"objects\":[{}]}}", vec!["{}"; MAX_VSPHERE_ENTITIES + 1].join(","));
    let Shipped { outcome, seen } = run_with(flow(vec![reply(OK, body.as_bytes())]), Limits::default())?;
    assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE]));
    assert_eq!(
        verdict(refusal(outcome)?)?,
        VsphereReadOnlyError::TooManyEntities { max: MAX_VSPHERE_ENTITIES }
    );
    Ok(())
}


#[test]
fn the_running_entity_total_and_the_entity_role_count_are_capped() -> TestResult {
    let mut entities = Entities::default();
    (0..MAX_VSPHERE_ENTITIES - 1).for_each(|index| {
        entities.seen.insert(format!("vm-{index}"));
    });
    let two = page_of(&[object("a", &[]), object("b", &[])], None);
    assert!(matches!(
        absorb_page(&mut entities, &two),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyEntities {
            max: MAX_VSPHERE_ENTITIES
        }))
    ));
    let one = page_of(&[object("a", &[])], None);
    assert_eq!(absorb_page(&mut entities, &one)?, None);
    let mut roles = Entities::default();
    let many = vec![ROLE_READ_ONLY; MAX_ENTITY_ROLES];
    let raw = serde_json::value::to_raw_value(&object("vm-1", &many))?;
    absorb_object(&mut roles, &raw)?;
    let over = vec![ROLE_READ_ONLY; MAX_ENTITY_ROLES + 1];
    let raw_over = serde_json::value::to_raw_value(&object("vm-2", &over))?;
    assert!(matches!(
        absorb_object(&mut roles, &raw_over),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyEntityRoles {
            max: MAX_ENTITY_ROLES
        }))
    ));
    Ok(())
}


#[test]
fn distinct_role_ids_are_capped_by_the_role_list_cap() -> TestResult {
    let mut entities = Entities::default();
    let ids = (0..MAX_VSPHERE_ROLES)
        .map(|index| i32::try_from(index).map_err(|_| "index"))
        .collect::<Result<Vec<_>, _>>()?;
    let raw = serde_json::value::to_raw_value(&object("vm-1", &[]))?;
    absorb_object(&mut entities, &raw)?;
    ids.chunks(MAX_ENTITY_ROLES).enumerate().try_for_each(|(chunk, part)| -> TestResult {
        let raw_part = serde_json::value::to_raw_value(&object(&format!("c-{chunk}"), part))?;
        absorb_object(&mut entities, &raw_part)?;
        Ok(())
    })?;
    assert_eq!(entities.roles.len(), MAX_VSPHERE_ROLES);
    let known = serde_json::value::to_raw_value(&object("again", &[0]))?;
    absorb_object(&mut entities, &known)?;
    let fresh = serde_json::value::to_raw_value(&object("fresh", &[ROLE_UNKNOWN + i32::try_from(MAX_VSPHERE_ROLES)?]))?;
    assert!(matches!(
        absorb_object(&mut entities, &fresh),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::UnknownRole))
    ));
    Ok(())
}


#[test]
fn role_list_counts_are_checked_before_any_role_is_built() -> TestResult {
    let many_roles = format!(
        "[{}]",
        (0..=MAX_VSPHERE_ROLES)
            .map(|id| format!("{{\"roleId\":{id}}}"))
            .collect::<Vec<_>>()
            .join(",")
    );
    assert!(matches!(
        parse_roles(many_roles.as_bytes()),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyRoles { max: MAX_VSPHERE_ROLES }))
    ));
    let privileges = |count: usize| format!("[{{\"roleId\":1,\"privilege\":[{}]}}]", vec!["\"a\""; count].join(","));
    assert_eq!(parse_roles(privileges(MAX_ROLE_PRIVILEGES).as_bytes())?.len(), 1);
    assert!(matches!(
        parse_roles(privileges(MAX_ROLE_PRIVILEGES + 1).as_bytes()),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyRolePrivileges {
            max: MAX_ROLE_PRIVILEGES
        }))
    ));
    let roles_needed = MAX_ROLE_GRANTS / MAX_ROLE_PRIVILEGES + 1;
    let heavy = (0..roles_needed)
        .map(|id| format!("{{\"roleId\":{id},\"privilege\":[{}]}}", vec!["\"a\""; MAX_ROLE_PRIVILEGES].join(",")))
        .collect::<Vec<_>>()
        .join(",");
    assert!(matches!(
        parse_roles(format!("[{heavy}]").as_bytes()),
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyRoleGrants {
            max: MAX_ROLE_GRANTS
        }))
    ));
    [
        "{}",
        "null",
        "[\"x\"]",
        "[{\"name\":\"x\"}]",
        "[{\"roleId\":\"1\"}]",
        "[{\"roleId\":1,\"privilege\":5}]",
    ]
    .iter()
    .try_for_each(|body| -> TestResult {
        assert!(matches!(
            parse_roles(body.as_bytes()),
            Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::UnreadableAnswer))
        ));
        Ok(())
    })
}


fn role_of(id: i32, privileges: &[String]) -> Role {
    Role {
        role_id: id,
        privilege: privileges.to_vec(),
    }
}


#[test]
fn the_report_names_at_most_the_cap_in_a_fixed_alphabet_and_counts_the_rest() -> TestResult {
    let mut entities = Entities::default();
    entities.roles.insert(ROLE_WRITER, "vm-4".to_owned());
    let mut privileges: Vec<String> = ["System.View", "System.Read"].iter().map(|text| (*text).to_owned()).collect();
    privileges.extend((0..MAX_REPORTED + EXTRA_PRIVILEGES).map(|index| format!("X.Priv{index:03}")));
    privileges.extend(
        ["Sys\u{e9}", "", "a b", &"A".repeat(MAX_ROLE_PRIVILEGES)]
            .iter()
            .map(|text| (*text).to_owned()),
    );
    let mut roles = BTreeMap::new();
    roles.insert(ROLE_WRITER, role_of(ROLE_WRITER, &privileges));
    let (named, entity, omitted) = match judge(&entities, &roles) {
        Err(VsphereReadOnlyError::HasWriteRights {
            privileges: named,
            entity,
            omitted,
        }) => Ok((named, entity, omitted)),
        other => Err(format!("{other:?}")),
    }?;
    assert_eq!(named.len(), MAX_REPORTED);
    assert_eq!(entity, "vm-4");
    assert_eq!(omitted, EXTRA_NAMES);
    assert!(named.iter().all(|name| name.starts_with("X.Priv")));
    Ok(())
}


#[test]
fn status_answers_after_the_view_exists_still_destroy_it_and_log_out() -> TestResult {
    [STATUS_ERROR, STATUS_REDIRECT, STATUS_NOT_FOUND]
        .iter()
        .try_for_each(|status| -> TestResult {
            let location = Reply {
                extra: "location: https://localhost:1/x\r\n",
                ..reply(*status, b"{\"faultMessage\":\"MARKER-7f3a91\"}")
            };
            let Shipped { outcome, seen } = run_with(flow(vec![location]), Limits::default())?;
            assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE]));
            let error = refusal(outcome)?;
            assert!(matches!(error, FetchError::Status(code) if code == *status));
            assert!(!format!("{error} {error:?}").contains(MARKER));
            Ok(())
        })?;
    let Shipped { outcome, seen } = run_with(
        flow(vec![
            reply(OK, &page_of(&[object("group-d1", &[ROLE_READ_ONLY])], None)),
            reply(STATUS_ERROR, b""),
        ]),
        Limits::default(),
    )?;
    assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE, ROLES_LINE]));
    assert!(matches!(refusal(outcome)?, FetchError::Status(code) if code == STATUS_ERROR));
    Ok(())
}


#[test]
fn oversized_and_endless_answers_are_cut_at_their_cap_and_the_view_still_ends() -> TestResult {
    let limits = Limits {
        max_bytes: SMALL_CAP,
        ..Limits::default()
    };
    let endless = Reply {
        endless: true,
        ..reply(OK, b"")
    };
    let big = reply(OK, &vec![b' '; OVER_SMALL_CAP]);
    [endless, big].into_iter().try_for_each(|answer| -> TestResult {
        let Shipped { outcome, seen } = run_with(flow(vec![answer]), limits.clone())?;
        assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE]));
        assert!(matches!(refusal(outcome)?, FetchError::TooLarge { max } if max == SMALL_CAP));
        Ok(())
    })?;
    let page = reply(OK, &page_of(&[object("group-d1", &[ROLE_READ_ONLY])], None));
    let Shipped { outcome, seen } = run_with(flow(vec![page, reply(OK, &vec![b' '; OVER_SMALL_CAP])]), limits)?;
    assert_eq!(lines(&seen), expected(&[RETRIEVE_LINE, ROLES_LINE]));
    assert!(matches!(refusal(outcome)?, FetchError::TooLarge { .. }));
    Ok(())
}


fn view_flow(answer: Reply) -> Vec<Reply> {
    vec![reply(OK, SERVICE_CONTENT), vi_login_reply(), answer, reply(NO_CONTENT, b"")]
}


fn view_refused(answer: Reply) -> Result<FetchError, Box<dyn Error>> {
    let Shipped { outcome, seen } = run_with(view_flow(answer), Limits::default())?;
    assert_eq!(lines(&seen), vec![SERVICE_LINE, LOGIN_LINE, VIEW_LINE, LOGOUT_LINE]);
    refusal(outcome)
}


#[test]
fn a_refused_view_answer_sends_no_destroy_and_the_session_still_ends() -> TestResult {
    let wrong_type = json!({"type": "Folder", "value": "view-1"}).to_string().into_bytes();
    let hostile = json!({"type": "ContainerView", "value": ".."}).to_string().into_bytes();
    let status = |code: u16| matches!(view_refused(reply(code, b"")), Ok(FetchError::Status(found)) if found == code);
    assert!(status(STATUS_ERROR));
    assert!(status(STATUS_REDIRECT));
    assert!(matches!(
        view_refused(reply(OK, &wrong_type))?,
        FetchError::VsphereReadOnly(VsphereReadOnlyError::BadReference)
    ));
    assert!(matches!(
        view_refused(reply(OK, &hostile))?,
        FetchError::VsphereReadOnly(VsphereReadOnlyError::BadReference)
    ));
    assert!(matches!(
        view_refused(reply(OK, b"<html>"))?,
        FetchError::VsphereReadOnly(VsphereReadOnlyError::UnreadableAnswer)
    ));
    assert!(matches!(
        view_refused(reply(OK, &vec![b' '; OVER_VIEW_BODY]))?,
        FetchError::TooLarge { max } if max == MAX_VIEW_BODY_BYTES
    ));
    Ok(())
}


#[test]
fn a_failed_destroy_is_logged_with_fixed_text_and_changes_nothing() -> TestResult {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Capture(writer.clone()))
            .finish(),
    );
    let replies = vec![
        reply(OK, SERVICE_CONTENT),
        vi_login_reply(),
        reply(OK, &view_body()),
        reply(OK, &page_of(&[object("group-d1", &[ROLE_WRITER])], None)),
        reply(OK, &roles_body(&[role(ROLE_WRITER, &["Folder.Delete", "System.View", "System.Read"])])),
        reply(STATUS_ERROR, b"MARKER-7f3a91"),
        reply(NO_CONTENT, b""),
    ];
    let Shipped { outcome, seen } = run_with(replies, Limits::default())?;
    drop(guard);
    assert!(matches!(verdict(refusal(outcome)?)?, VsphereReadOnlyError::HasWriteRights { .. }));
    assert_eq!(lines(&seen).last(), Some(&LOGOUT_LINE));
    let logged = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(
        logged.contains("vsphere check destroy view failed: the server answered status 500"),
        "{logged}"
    );
    assert!(!logged.contains(MARKER) && !logged.contains(VI_ID) && !logged.contains("p@ss"));
    Ok(())
}


#[test]
fn production_builds_five_seconds_for_each_drop_request() -> TestResult {
    let production = DropDeadlines::default();
    assert_eq!(production.destroy_view, Duration::from_secs(PRODUCTION_DROP_SECONDS));
    assert_eq!(production.logout, Duration::from_secs(PRODUCTION_DROP_SECONDS));
    Ok(())
}


#[test]
fn slow_drop_replies_succeed_under_the_injected_deadlines() -> TestResult {
    LazyLock::force(&ANCHOR);
    let buffer = Arc::new(Mutex::new(Vec::new()));
    let writer = buffer.clone();
    let guard = tracing::subscriber::set_default(
        tracing_subscriber::fmt()
            .with_ansi(false)
            .with_writer(move || Capture(writer.clone()))
            .finish(),
    );
    let (destroy_arrived, destroy_arrival) = channel();
    let (destroy_release, destroy_held) = channel();
    let (logout_arrived, logout_arrival) = channel();
    let (logout_release, logout_held) = channel();
    let mut replies = flow(vec![reply(OK, b"{}")]);
    let logout = replies.pop().ok_or("no logout reply")?;
    let destroy = replies.pop().ok_or("no destroy reply")?;
    replies.push(Reply {
        hold: Some(Hold {
            arrived: destroy_arrived,
            release: destroy_held,
        }),
        ..destroy
    });
    replies.push(Reply {
        hold: Some(Hold {
            arrived: logout_arrived,
            release: logout_held,
        }),
        ..logout
    });
    let releaser = spawn(move || -> Result<(), Box<dyn Error + Send + Sync>> {
        destroy_arrival.recv()?;
        sleep(OVER_PRODUCTION_DROP);
        destroy_release.send(())?;
        logout_arrival.recv()?;
        sleep(OVER_PRODUCTION_DROP);
        logout_release.send(())?;
        Ok(())
    });
    let Shipped { seen, .. } = run_with(replies, Limits::default())?;
    drop(guard);
    let logged = String::from_utf8(buffer.lock().map_err(|_| "poisoned")?.clone())?;
    assert!(!logged.contains("failed"), "{logged}");
    releaser.join().map_err(|_| "releaser panicked")?.map_err(|error| error.to_string())?;
    assert!(lines(&seen).contains(&DESTROY_LINE));
    assert!(lines(&seen).contains(&LOGOUT_LINE));
    Ok(())
}
