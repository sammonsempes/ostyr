use crate::error::{FetchError, VsphereReadOnlyError};
use crate::fetch::{call_body, remaining, send, Call, STATUS_OK};
use crate::limits::{MAX_ENTITY_ROLES, MAX_VIEW_BODY_BYTES, MAX_VSPHERE_ENTITIES, MAX_VSPHERE_PAGES, MAX_VSPHERE_ROLES, VSPHERE_PAGE_OBJECTS};
use crate::vsphere_check::{check_moid, checked_reference, vi_url, Reference, ServiceRefs, ViSession, CONTENT_TYPE_HEADER, JSON_TYPE};
use crate::vsphere_fetch::{VsphereSettings, SESSION_HEADER, STATUS_NO_CONTENT};
use serde::de::IgnoredAny;
use serde::Deserialize;
use serde_json::json;
use serde_json::value::RawValue;
use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};
use tracing::warn;
use ureq::http::Method;


pub const DESTROY_VIEW_SECONDS: u64 = 5;


pub const DESTROY_VIEW_DEADLINE: Duration = Duration::from_secs(DESTROY_VIEW_SECONDS);


pub const EFFECTIVE_ROLE: &str = "effectiveRole";


pub const ARRAY_OF_INT: &str = "ArrayOfInt";


/// What one check run reads from: the open VI session, the settings, the object ids and the one deadline.
pub struct Query<'a> {
    pub session: &'a ViSession,
    pub settings: &'a VsphereSettings,
    pub refs: &'a ServiceRefs,
    pub deadline: Instant,
}


/// Every entity moId answered, and for each role id the first entity moId that holds it.
#[derive(Debug, Default)]
pub struct Entities {
    pub seen: BTreeSet<String>,
    pub roles: BTreeMap<i32, String>,
}


/// A live container view; dropping it sends `DestroyView`.
pub struct ViewGuard<'a> {
    pub session: &'a ViSession,
    pub api_url: String,
    pub view: String,
}


#[derive(Deserialize)]
struct PageCount {
    #[serde(default)]
    objects: Vec<IgnoredAny>,
}


#[derive(Deserialize)]
struct Page<'a> {
    #[serde(default)]
    token: Option<String>,
    #[serde(borrow, default)]
    objects: Vec<&'a RawValue>,
}


#[derive(Deserialize)]
struct Property<'a> {
    name: String,
    #[serde(borrow)]
    val: &'a RawValue,
}


#[derive(Deserialize)]
struct ObjectContent<'a> {
    obj: Reference,
    #[serde(rename = "propSet", borrow)]
    prop_set: (Property<'a>,),
    #[serde(rename = "missingSet", default)]
    missing_set: Vec<IgnoredAny>,
}


#[derive(Deserialize)]
struct RoleValueCount {
    #[serde(rename = "_typeName")]
    type_name: String,
    #[serde(rename = "_value")]
    value: Vec<IgnoredAny>,
}


#[derive(Deserialize)]
struct RoleValue {
    #[serde(rename = "_value")]
    value: Vec<i32>,
}


pub fn unreadable(_: serde_json::Error) -> FetchError {
    FetchError::VsphereReadOnly(VsphereReadOnlyError::UnreadableAnswer)
}


pub fn entity_error() -> FetchError {
    FetchError::VsphereReadOnly(VsphereReadOnlyError::UnreadableEntity)
}


pub fn unreadable_entity(_: serde_json::Error) -> FetchError {
    entity_error()
}


/// One POST of a JSON body with the session id; the answer is read up to `max` bytes.
pub fn vi_post(session: &ViSession, url: &str, body: &[u8], max: u64, remaining_time: Duration) -> Result<Vec<u8>, FetchError> {
    let call = Call {
        method: Method::POST,
        url,
        headers: &[(CONTENT_TYPE_HEADER, JSON_TYPE), (SESSION_HEADER, &session.id)],
        body,
        accepted: &[STATUS_OK],
    };
    call_body(&session.agent, &call, max, remaining_time)
}


/// `POST .../ViewManager/<moId>/CreateContainerView` over the root folder; the guard exists as soon as the view reference is checked.
pub fn create_view<'a>(query: &Query<'a>) -> Result<ViewGuard<'a>, FetchError> {
    let api_url = &query.settings.api_url;
    let url = vi_url(api_url, "ViewManager", &query.refs.view_manager, "CreateContainerView");
    let body = json!({
        "container": {"type": "Folder", "value": query.refs.root_folder},
        "type": ["ManagedEntity"],
        "recursive": true,
    })
    .to_string()
    .into_bytes();
    let answer = vi_post(query.session, &url, &body, MAX_VIEW_BODY_BYTES, remaining(query.deadline))?;
    let reference: Reference = serde_json::from_slice(&answer).map_err(unreadable)?;
    let view = checked_reference(reference, "ContainerView")?;
    Ok(ViewGuard {
        session: query.session,
        api_url: api_url.clone(),
        view,
    })
}


/// `POST .../ContainerView/<moId>/DestroyView` under its own short deadline.
pub fn destroy_view(guard: &ViewGuard) -> Result<(), FetchError> {
    let url = vi_url(&guard.api_url, "ContainerView", &guard.view, "DestroyView");
    let call = Call {
        method: Method::POST,
        url: &url,
        headers: &[(SESSION_HEADER, &guard.session.id)],
        body: &[],
        accepted: &[STATUS_OK, STATUS_NO_CONTENT],
    };
    send(&guard.session.agent, &call, guard.session.deadlines.destroy_view).map(|_| ())
}


impl Drop for ViewGuard<'_> {
    fn drop(&mut self) {
        if let Err(error) = destroy_view(self) {
            let text = error.to_string();
            warn!("vsphere check destroy view failed: {text}");
        }
    }
}


/// Two object specs: the view (skipped, traversed) and the root folder itself, which the view does not contain.
pub fn first_page_body(refs: &ServiceRefs, view: &str) -> Vec<u8> {
    json!({
        "specSet": [{
            "propSet": [{"type": "ManagedEntity", "pathSet": [EFFECTIVE_ROLE]}],
            "objectSet": [
                {
                    "obj": {"type": "ContainerView", "value": view},
                    "skip": true,
                    "selectSet": [{"_typeName": "TraversalSpec", "type": "ContainerView", "path": "view", "skip": false}],
                },
                {"obj": {"type": "Folder", "value": refs.root_folder}, "skip": false},
            ],
        }],
        "options": {"maxObjects": VSPHERE_PAGE_OBJECTS},
    })
    .to_string()
    .into_bytes()
}


pub fn continue_body(token: &str) -> Vec<u8> {
    json!({"token": token}).to_string().into_bytes()
}


fn check_count(known: usize, listed: usize, limit: usize) -> Result<(), FetchError> {
    if known.saturating_add(listed) > limit {
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyEntities { max: limit }))
    } else {
        Ok(())
    }
}


fn read_role_ids(property: &Property) -> Result<Vec<i32>, FetchError> {
    let counted: RoleValueCount = serde_json::from_str(property.val.get()).map_err(unreadable_entity)?;
    if counted.type_name != ARRAY_OF_INT {
        Err(entity_error())
    } else if counted.value.len() > MAX_ENTITY_ROLES {
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyEntityRoles {
            max: MAX_ENTITY_ROLES,
        }))
    } else {
        let value: RoleValue = serde_json::from_str(property.val.get()).map_err(unreadable_entity)?;
        Ok(value.value)
    }
}


fn keep_role(entities: &mut Entities, role: i32, entity: &str) -> Result<(), FetchError> {
    if entities.roles.len() >= MAX_VSPHERE_ROLES && !entities.roles.contains_key(&role) {
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::UnknownRole))
    } else {
        entities.roles.entry(role).or_insert_with(|| entity.to_owned());
        Ok(())
    }
}


/// One ObjectContent: no missing property, one `effectiveRole` of `ArrayOfInt`, a checked moId, answered once.
pub fn absorb_object(entities: &mut Entities, raw: &RawValue) -> Result<(), FetchError> {
    let object: ObjectContent = serde_json::from_str(raw.get()).map_err(unreadable_entity)?;
    let (property,) = &object.prop_set;
    if !object.missing_set.is_empty() || property.name != EFFECTIVE_ROLE {
        Err(entity_error())
    } else {
        check_moid(&object.obj.value)?;
        let roles = read_role_ids(property)?;
        if entities.seen.insert(object.obj.value.clone()) {
            roles.iter().try_for_each(|role| keep_role(entities, *role, &object.obj.value))
        } else {
            Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::DuplicateEntity))
        }
    }
}


/// One page: objects counted (and the running total) before any is built, then each one read alone; returns the continuation token.
pub fn absorb_page(entities: &mut Entities, body: &[u8]) -> Result<Option<String>, FetchError> {
    let counted: PageCount = serde_json::from_slice(body).map_err(unreadable)?;
    check_count(entities.seen.len(), counted.objects.len(), MAX_VSPHERE_ENTITIES)?;
    let page: Page = serde_json::from_slice(body).map_err(unreadable)?;
    page.objects.iter().try_for_each(|raw| absorb_object(entities, raw))?;
    Ok(page.token)
}


/// The first page, then `ContinueRetrievePropertiesEx` while a token remains; at most `MAX_VSPHERE_PAGES` requests, a token left after them is refused.
pub fn collect_entities(query: &Query, guard: &ViewGuard) -> Result<Entities, FetchError> {
    let max = query.settings.limits.max_bytes;
    let collector = &query.refs.property_collector;
    let retrieve = vi_url(&query.settings.api_url, "PropertyCollector", collector, "RetrievePropertiesEx");
    let more = vi_url(&query.settings.api_url, "PropertyCollector", collector, "ContinueRetrievePropertiesEx");
    let mut entities = Entities::default();
    let first = vi_post(
        query.session,
        &retrieve,
        &first_page_body(query.refs, &guard.view),
        max,
        remaining(query.deadline),
    )?;
    let mut token = absorb_page(&mut entities, &first)?;
    let mut pages = 1;
    while let Some(text) = token.clone().filter(|_| pages < MAX_VSPHERE_PAGES) {
        let body = vi_post(query.session, &more, &continue_body(&text), max, remaining(query.deadline))?;
        token = absorb_page(&mut entities, &body)?;
        pages += 1;
    }
    if token.is_some() {
        Err(FetchError::VsphereReadOnly(VsphereReadOnlyError::TooManyPages { max: MAX_VSPHERE_PAGES }))
    } else {
        Ok(entities)
    }
}
