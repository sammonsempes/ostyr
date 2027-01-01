use crate::api::{encode_asset_id, parse_oncall_id, valid_case_id, valid_id};
use crate::error::ApiFailure;
use crate::model::{Language, WebState};
use crate::pages::{error_body, layout, way_out, NAV};
use crate::routes::{html_response, language_of, refusal};
use crate::session::{find_session, menu_of};
use crate::strings::text;
use crate::terminal::{terminal_on, TERMINAL_PATH};
use crate::terminal_page::SHELL_CONFIRM_PATH;
use crate::types::{Form, Refused, SharedWeb};
use axum::extract::{MatchedPath, Request, State};
use axum::http::header::{HeaderValue, CONTENT_TYPE, LOCATION};
use axum::http::{HeaderMap, Method, StatusCode, Uri};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use maud::Markup;
use url::form_urlencoded;


/// A refusal before it is drawn: the layer adds the ways out, which depend on the route and on the session, never on the handler.
#[derive(Debug, Clone)]
pub struct Refusal {
    pub language: Language,
    pub title: &'static str,
    pub body: Markup,
}


/// An object with a page of its own.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ObjectPage {
    Alert,
    Case,
    Oncall,
}


/// The routes below the page of an object; every other route goes back to the list of its first segment.
pub const OBJECT_ROUTES: [(&str, ObjectPage); 7] = [
    ("/alerts/{id}/triage", ObjectPage::Alert),
    ("/cases/{id}/action", ObjectPage::Case),
    ("/cases/{id}/comment", ObjectPage::Case),
    ("/cases/{id}/alerts", ObjectPage::Case),
    ("/cases/{id}/observables", ObjectPage::Case),
    ("/oncall/{id}/acknowledge", ObjectPage::Oncall),
    ("/oncall/{id}/resolve", ObjectPage::Oncall),
];


pub const DONE_FIELD: &str = "done";


pub const DONE_SAVED: &str = "saved";


pub const DONE_COMMENTED: &str = "commented";


pub const DONE_LINKED: &str = "linked";


pub const DONE_ADDED: &str = "added";


pub const DONE_HELD: &str = "held";


pub const DONE_SENT: &str = "sent";


/// The words an address may carry and the text of each: anybody can put one in a link, so none announces a security act.
pub const DONE_WORDS: [(&str, &str); 7] = [
    (DONE_SAVED, "done_saved"),
    (DONE_COMMENTED, "done_commented"),
    (DONE_LINKED, "done_linked"),
    (DONE_ADDED, "done_added"),
    (DONE_HELD, "obs_already"),
    (DONE_SENT, "done_sent"),
    ("stored", "done_stored"),
];


pub const LOGIN_PATH: &str = "/login";


/// The alert a person asked for before the sign-in: in the query of the sign-in page and in its password form.
pub const ALERT_FIELD: &str = "alert";


/// The sign-in page after a write whose page could not be read because the session ended.
pub const LOGIN_STORED_PATH: &str = "/login?done=stored";


pub const HOME_PATH: &str = "/";


/// What the layer keeps of the request it lets through.
#[derive(Debug)]
pub struct Asked {
    pub headers: HeaderMap,
    pub uri: Uri,
    pub route: Option<String>,
    pub read: bool,
}


/// The address of an object: a fixed prefix and an id inside its grammar, percent-encoded; anything else is a missing object.
pub fn object_address(object: ObjectPage, id: &str) -> Result<String, ApiFailure> {
    let (prefix, checked) = match object {
        ObjectPage::Alert => ("/alerts/", valid_id(id).then(|| id.to_owned())),
        ObjectPage::Case => ("/cases/", valid_case_id(id).then(|| id.to_owned())),
        ObjectPage::Oncall => ("/oncall/", parse_oncall_id(id).map(|number| number.to_string())),
    };
    checked
        .map(|known| format!("{prefix}{}", encode_asset_id(&known)))
        .ok_or(ApiFailure::NotFound)
}


pub fn object_label(object: ObjectPage) -> &'static str {
    match object {
        ObjectPage::Alert => "title_alert",
        ObjectPage::Case => "title_case",
        ObjectPage::Oncall => "title_oncall_alert",
    }
}


/// The routes whose first segment is not their list.
pub const LISTED_ROUTES: [(&str, &str); 5] = [
    ("/step-up/update", "/orders"),
    ("/step-up/change_policy", "/orders"),
    ("/step-up/deployment", "/deployments"),
    ("/machines/{agent}/software", "/hosts"),
    (SHELL_CONFIRM_PATH, TERMINAL_PATH),
];


/// The list a route belongs to, by `LISTED_ROUTES`, else by the first segment of the route's own template, never of the address.
pub fn list_of(route: &str) -> Option<(String, &'static str)> {
    let listed = LISTED_ROUTES.iter().find(|(known, _)| *known == route).map_or(route, |(_, list)| *list);
    let segment = listed.split('/').nth(1)?;
    NAV.iter()
        .find(|(path, _)| path.strip_prefix('/') == Some(segment))
        .map(|(path, label)| ((*path).to_owned(), *label))
}


/// The object page above a route below it, `None` when the route has none or the id fails its grammar.
pub fn object_of(route: &str, path: &str) -> Option<(String, &'static str)> {
    let (_, object) = OBJECT_ROUTES.iter().find(|(template, _)| *template == route)?;
    path.split('/')
        .nth(OBJECT_SEGMENT)
        .and_then(|id| object_address(*object, id).ok())
        .map(|address| (address, object_label(*object)))
}


/// The position of the id in `/<list>/<id>/<action>`, the empty text before the first `/` counted.
const OBJECT_SEGMENT: usize = 2;


/// The page above a route; a missing object sends back to its list, because its own page would be missing too.
pub fn parent_of(route: &str, path: &str, status: StatusCode) -> Option<(String, &'static str)> {
    object_of(route, path)
        .filter(|_| status != StatusCode::NOT_FOUND)
        .or_else(|| list_of(route))
}


/// The text of the `done` word of a query, `None` for any other word.
pub fn done_text(query: &Form) -> Option<&'static str> {
    let word = query.get(DONE_FIELD)?;
    DONE_WORDS.iter().find(|(known, _)| known == word).map(|(_, key)| *key)
}


/// Only a read can carry a `done` word: an answer to a write says itself what happened.
pub fn done_asked(asked: &Asked) -> Option<&'static str> {
    let query: Form = form_urlencoded::parse(asked.uri.query().unwrap_or("").as_bytes()).into_owned().collect();
    done_text(&query).filter(|_| asked.read)
}


/// The id of a text that passed the grammar of an alert, `None` for anything else.
pub fn known_alert(id: &str) -> Option<&str> {
    Some(id).filter(|text| valid_id(text))
}


/// The alert named by the query of the sign-in page; a name given twice is no alert.
pub fn alert_asked(query: &str) -> Option<String> {
    let mut named = form_urlencoded::parse(query.as_bytes()).filter(|(name, _)| name == ALERT_FIELD);
    named
        .next()
        .filter(|_| named.next().is_none())
        .and_then(|(_, id)| known_alert(&id).map(str::to_owned))
}


/// The refusal of an alert page that sends to the sign-in page also names the alert; after a write the page must say that it is stored instead.
pub fn keep_alert(mut refused: Refused, id: &str, query: &Form) -> Refused {
    let signs_in = refused.headers().get(LOCATION).is_some_and(|value| value == LOGIN_PATH);
    if let Some(known) = known_alert(id).filter(|_| signs_in && done_text(query).is_none()) {
        let address = location_value(&format!("{LOGIN_PATH}?{ALERT_FIELD}={known}"));
        refused.headers_mut().insert(LOCATION, address);
    }
    refused
}


pub fn location_value(address: &str) -> HeaderValue {
    HeaderValue::from_str(address).unwrap_or_else(|error| {
        let cause = error.to_string();
        tracing::error!(cause, "an address is not a valid header value");
        HeaderValue::from_static(HOME_PATH)
    })
}


/// A redirect to an address built by `object_address` or `list_of`, never to text of the request.
pub fn redirect_to(address: &str) -> Response {
    (StatusCode::SEE_OTHER, [(LOCATION, location_value(address))]).into_response()
}


/// The answer to a write that worked: the page of the object, read again by the browser, with one word for its note.
pub fn redirect_done(address: &str, word: &'static str) -> Response {
    redirect_to(&format!("{address}?{DONE_FIELD}={word}"))
}


/// A write address asked with a `GET` is the page above it.
pub async fn show_parent(route: MatchedPath, uri: Uri) -> Response {
    let address = parent_of(route.as_str(), uri.path(), StatusCode::OK).map_or(HOME_PATH.to_owned(), |(found, _)| found);
    redirect_to(&address)
}


/// Axum answers a path it cannot decode with its own plain text: a page of ours takes its place.
pub fn unread_path(response: &Response) -> bool {
    response.status() == StatusCode::BAD_REQUEST
        && response
            .headers()
            .get(CONTENT_TYPE)
            .is_some_and(|value| value.as_bytes().starts_with(b"text/plain"))
}


pub fn refusal_page(state: &WebState, asked: &Asked, status: StatusCode, refusal: &Refusal) -> Response {
    let principal = find_session(state, &asked.headers);
    let menu = principal.as_ref().map(menu_of);
    let back = asked
        .route
        .as_deref()
        .and_then(|route| parent_of(route, asked.uri.path(), status))
        .filter(|(address, _)| address != TERMINAL_PATH || terminal_on(state));
    let done = done_asked(asked).map(|key| text(refusal.language, key));
    let absent = status == StatusCode::FORBIDDEN && absent_page(state, asked);
    let reason = if absent {
        error_body(refusal.language, "error_absent_page")
    } else {
        refusal.body.clone()
    };
    let body = way_out(refusal.language, menu.is_some(), done, &reason, back.as_ref());
    html_response(status, &layout(refusal.language, refusal.title, menu, body), &[])
}


/// The API gives the same 403 for a module that is off and for a missing right, so only the setting tells them apart.
pub fn absent_page(state: &WebState, asked: &Asked) -> bool {
    let list = asked.route.as_deref().and_then(list_of);
    list.is_some_and(|(address, _)| state.absent_pages.load().contains(&address))
}


/// A session that ended under a page asked with a `done` word: the sign-in page says that what was sent is stored.
pub fn ended_after_write(asked: &Asked, response: &Response) -> bool {
    done_asked(asked).is_some() && response.headers().get(LOCATION).is_some_and(|value| value == LOGIN_PATH)
}


/// Draws every refusal with its ways out, whatever handler made it.
pub async fn draw_refusals(State(state): State<SharedWeb>, request: Request, next: Next) -> Response {
    let asked = Asked {
        headers: request.headers().clone(),
        uri: request.uri().clone(),
        route: request.extensions().get::<MatchedPath>().map(|found| found.as_str().to_owned()),
        read: request.method() == Method::GET,
    };
    let answered = next.run(request).await;
    let mut response = if unread_path(&answered) {
        refusal(language_of(&asked.headers), StatusCode::BAD_REQUEST, "error_bad_request")
    } else {
        answered
    };
    if ended_after_write(&asked, &response) {
        response.headers_mut().insert(LOCATION, HeaderValue::from_static(LOGIN_STORED_PATH));
    }
    match response.extensions().get::<Refusal>() {
        Some(found) => refusal_page(&state, &asked, response.status(), found),
        None => response,
    }
}
