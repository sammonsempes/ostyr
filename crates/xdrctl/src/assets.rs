use crate::alerts::{is_hidden, map_status, page_path, printable, valid_cursor};
use crate::commands::{bad_reply, call_with_session, FIRST_SUCCESS};
use crate::dhcp::{valid_mac, UNUSABLE_MAC};
use crate::error::CliError;
use crate::model::{AssetAttributeView, AssetDetailView, AssetKeyView, AssetPageView, AssetSummaryView, Context, HttpMethod, Report};
use crate::paste::{inert_text, paste_decode, paste_decode_optional, paste_if, UNUSABLE_ID, UNUSABLE_KEY, UNUSABLE_NAME};
use crate::reports::shown_if;
use crate::risk::valid_risk_id;
use crate::vulns::next_cursor_line;
use percent_encoding::{utf8_percent_encode, AsciiSet, NON_ALPHANUMERIC};


pub const ASSET_ID_MAX_BYTES: usize = 512;


/// Everything outside RFC 3986 unreserved characters is encoded, so an id is always one path segment.
pub const ID_ENCODE_SET: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'.').remove(b'_').remove(b'~');


pub const DOT_SEGMENTS: [&str; 2] = [".", ".."];


pub const ENCODED_DOT: &str = "%2E";


/// The id grammar checked before any request: 1 to 512 bytes, no hidden character, no leading `-`.
pub fn valid_asset_id(id: &str) -> bool {
    !id.is_empty() && id.len() <= ASSET_ID_MAX_BYTES && !id.starts_with('-') && !id.chars().any(is_hidden)
}


/// One path segment: `.` and `..` get their dots encoded too, so no client or proxy can resolve them.
pub fn id_segment(id: &str) -> String {
    if DOT_SEGMENTS.contains(&id) {
        id.replace('.', ENCODED_DOT)
    } else {
        utf8_percent_encode(id, ID_ENCODE_SET).to_string()
    }
}


pub fn table_row(asset: &AssetSummaryView) -> String {
    let counts = &asset.counts;
    [
        paste_if(&asset.id, valid_asset_id, UNUSABLE_ID),
        printable(&asset.kind),
        printable(&asset.lifecycle),
        asset.version.to_string(),
        counts.keys.to_string(),
        counts.attributes.to_string(),
        counts.open_conflicts.to_string(),
    ]
    .join("\t")
}


pub fn list_text(page: &AssetPageView) -> String {
    let footer = page
        .next_cursor
        .as_deref()
        .map_or_else(|| "no more assets".to_owned(), |cursor| next_cursor_line(cursor, valid_cursor));
    std::iter::once("id\tkind\tlifecycle\tversion\tkeys\tattributes\topen conflicts".to_owned())
        .chain(page.items.iter().map(table_row))
        .chain(std::iter::once(footer))
        .collect::<Vec<_>>()
        .join("\n")
}


/// A key value another command takes back: a `mac` for `dhcp mac`, a name or id for `risk show` and `vulns show`; any other key kind prints a marker.
pub fn key_paste_text(key: &AssetKeyView) -> String {
    match key.key.as_str() {
        "mac" => shown_if(&key.value, valid_mac, UNUSABLE_MAC),
        "name" | "cloud_id" | "serial_number" => paste_if(&key.value, valid_risk_id, UNUSABLE_NAME),
        _ => UNUSABLE_KEY.to_owned(),
    }
}


pub fn key_line(key: &AssetKeyView) -> String {
    format!("key: {} = {}", printable(&key.key), key_paste_text(key))
}


pub fn attribute_line(attribute: &AssetAttributeView) -> String {
    format!(
        "attribute: {} = {} (source {})",
        inert_text(&attribute.name),
        inert_text(&attribute.value),
        printable(&attribute.source)
    )
}


pub fn truncated_line(asset: &AssetDetailView) -> Option<String> {
    asset.truncated.then(|| {
        let counts = &asset.summary.counts;
        format!(
            "truncated (showing {} of {} keys, {} of {} attributes)",
            asset.keys.len(),
            counts.keys,
            asset.attributes.len(),
            counts.attributes
        )
    })
}


pub fn show_text(asset: &AssetDetailView) -> String {
    let summary = &asset.summary;
    let counts = &summary.counts;
    [
        format!("id: {}", paste_if(&summary.id, valid_asset_id, UNUSABLE_ID)),
        format!("kind: {}", printable(&summary.kind)),
        format!("lifecycle: {}", printable(&summary.lifecycle)),
        format!("version: {}", summary.version),
        format!(
            "counts: keys {} attributes {} open conflicts {}",
            counts.keys, counts.attributes, counts.open_conflicts
        ),
    ]
    .into_iter()
    .chain(asset.keys.iter().map(key_line))
    .chain(asset.attributes.iter().map(attribute_line))
    .chain(truncated_line(asset))
    .collect::<Vec<_>>()
    .join("\n")
}


pub fn assets_list(ctx: &Context, limit: Option<u32>, cursor: Option<&str>) -> Result<Report, CliError> {
    let wire_cursor = paste_decode_optional(cursor, "cursor")?;
    let path = page_path("/assets", limit, wire_cursor.as_deref())?;
    let body = call_with_session(ctx, HttpMethod::Get, &path).map_err(map_status)?;
    let page: AssetPageView = serde_json::from_str(&body).map_err(bad_reply(FIRST_SUCCESS))?;
    Ok(Report {
        text: list_text(&page),
        json: serde_json::from_str(&body)?,
    })
}


pub fn assets_show(ctx: &Context, id: &str) -> Result<Report, CliError> {
    let decoded = paste_decode(id, "asset id")?;
    if valid_asset_id(&decoded) {
        let body = call_with_session(ctx, HttpMethod::Get, &format!("/assets/{}", id_segment(&decoded))).map_err(map_status)?;
        let asset: AssetDetailView = serde_json::from_str(&body).map_err(bad_reply(FIRST_SUCCESS))?;
        Ok(Report {
            text: show_text(&asset),
            json: serde_json::from_str(&body)?,
        })
    } else {
        Err(CliError::InvalidArgument("asset id"))
    }
}
