use crate::channel::{check_discord_target, DISCORD_HOST};
use crate::error::{transport_kind, TransportError};
use crate::limits::{DISCORD_ID_LEN, DISCORD_TOKEN_LEN, PHASE_RESERVE};
use crate::load::read_file_limited;
use crate::model::{Channel, ChannelKind, Message};
use crate::secret::read_secret;
use crate::settings::TransportSettings;
use crate::smtp::send_mail;
use crate::types::Headers;
use core_config::reload::{current_config, ReloadEngine};
use serde_json::json;
use std::path::Path;
use std::time::Duration;
use ureq::config::Config;
use ureq::http::StatusCode;
use ureq::tls::{Certificate, RootCerts, TlsConfig};
use ureq::Agent;
use url::Url;
use zeroize::Zeroizing;


pub const FORBIDDEN_CHARS: [char; 4] = ['\u{2028}', '\u{2029}', '\u{0085}', '\0'];


pub const JSON_TYPE: &str = "application/json";


/// Message flag SUPPRESS_EMBEDS (1 << 2): a URL in a label is never unfurled, so Discord never fetches it.
pub const DISCORD_SUPPRESS_EMBEDS: u64 = 4;


pub const TEXT_TYPE: &str = "text/plain; charset=utf-8";


/// What goes on the wire: a content type, a body and extra headers (a secret one is zeroised on drop).
pub struct Payload {
    pub content_type: &'static str,
    pub body: String,
    pub headers: Headers,
}


/// Line and paragraph separators, NEL and NUL are refused in every kind: parsers disagree on them.
pub fn check_text(message: &Message) -> Result<(), TransportError> {
    if message.subject.contains(FORBIDDEN_CHARS) || message.body.contains(FORBIDDEN_CHARS) {
        Err(TransportError::ForbiddenChar)
    } else {
        Ok(())
    }
}


/// The URL the request goes to is the parsed one, never the raw target text (`Url::parse` strips tabs and line breaks).
pub fn https_url(channel: &Channel) -> Result<Url, TransportError> {
    match Url::parse(&channel.target) {
        Ok(url) if url.scheme() == "https" => Ok(url),
        _ => Err(TransportError::Target),
    }
}


pub fn payload(kind: ChannelKind, message: &Message) -> Result<Payload, TransportError> {
    let text = format!("{}\n{}", message.subject, message.body);
    match kind {
        ChannelKind::Smtp => Err(TransportError::NotHttps),
        ChannelKind::Webhook => Ok(Payload {
            content_type: JSON_TYPE,
            body: message.body.clone(),
            headers: Vec::new(),
        }),
        ChannelKind::Ntfy => Ok(Payload {
            content_type: TEXT_TYPE,
            body: message.body.clone(),
            headers: vec![("Title", Zeroizing::new(message.subject.clone()))],
        }),
        ChannelKind::Teams | ChannelKind::Slack => Ok(Payload {
            content_type: JSON_TYPE,
            body: json!({ "text": text }).to_string(),
            headers: Vec::new(),
        }),
        ChannelKind::Discord => Ok(Payload {
            content_type: JSON_TYPE,
            body: json!({ "content": text, "allowed_mentions": { "parse": [] }, "flags": DISCORD_SUPPRESS_EMBEDS }).to_string(),
            headers: Vec::new(),
        }),
        ChannelKind::Sms => Ok(Payload {
            content_type: JSON_TYPE,
            body: json!({ "message": text }).to_string(),
            headers: Vec::new(),
        }),
    }
}


/// With a CA file only that CA is trusted; no redirect is followed and no proxy is read from the environment.
pub fn build_agent(settings: &TransportSettings) -> Result<Agent, TransportError> {
    let roots = match &settings.ca_file {
        Some(path) => {
            let pem = read_file_limited(Path::new(path)).map_err(|error| TransportError::CaFile(Box::new(error)))?;
            RootCerts::new_with_certs(&[Certificate::from_pem(pem.as_bytes()).map_err(TransportError::Certificate)?])
        }
        None => RootCerts::WebPki,
    };
    let total = Duration::from_millis(settings.timeout_millis);
    let phase = total.saturating_sub(total / PHASE_RESERVE);
    let config = Config::builder()
        .tls_config(TlsConfig::builder().root_certs(roots).build())
        .timeout_global(Some(total))
        .timeout_resolve(Some(phase))
        .timeout_connect(Some(phase))
        .max_redirects(0)
        .https_only(true)
        .http_status_as_error(false)
        .proxy(None)
        .build();
    Ok(Agent::new_with_config(config))
}


/// The response body is never read: only the status counts, so a hostile receiver cannot feed anything back.
pub fn post(agent: &Agent, url: &Url, payload: &Payload) -> Result<(), TransportError> {
    let request = agent.post(url.as_str()).content_type(payload.content_type);
    let response = payload
        .headers
        .iter()
        .fold(request, |pending, (name, value)| pending.header(*name, value.as_str()))
        .send(payload.body.as_str())
        .map_err(|error| TransportError::Request(transport_kind(&error)))?;
    let status = response.status();
    if status.is_success() {
        Ok(())
    } else if status == StatusCode::TOO_MANY_REQUESTS {
        Err(TransportError::RateLimited)
    } else if status.is_server_error() {
        Err(TransportError::ServerFault)
    } else {
        Err(TransportError::Status)
    }
}


/// One send with one settings snapshot; the secret, when the channel has one, becomes the bearer token and is zeroised on drop.
pub fn send_one(settings: &TransportSettings, channel: &Channel, message: &Message) -> Result<(), TransportError> {
    match channel.kind {
        ChannelKind::Smtp => send_mail(settings, channel, message),
        _ => send_https(settings, channel, message),
    }
}


/// Every kind but smtp: a POST to the channel's https URL.
pub fn send_https(settings: &TransportSettings, channel: &Channel, message: &Message) -> Result<(), TransportError> {
    match channel.kind {
        ChannelKind::Discord => send_discord(settings, channel, message, DISCORD_HOST, None),
        _ => send_bearer(settings, channel, message),
    }
}


/// `<id>/<token>`: digits then `[A-Za-z0-9_-]`, one `/`, both bounded; nothing that can move the path or add a query.
pub fn discord_secret_parts(secret: &str) -> Option<(&str, &str)> {
    let within = |text: &str, max: usize, accepted: fn(char) -> bool| !text.is_empty() && text.len() <= max && text.chars().all(accepted);
    secret.split_once('/').filter(|(id, token)| {
        within(id, DISCORD_ID_LEN, |character| character.is_ascii_digit())
            && within(token, DISCORD_TOKEN_LEN, |character| {
                character.is_ascii_alphanumeric() || character == '_' || character == '-'
            })
    })
}


/// The posted URL is the validated base with the id and the token pushed as two path segments (never `Url::join`), and its path is checked.
pub fn discord_post_url(base: &Url, secret: &str) -> Result<Url, TransportError> {
    let (id, token) = discord_secret_parts(secret).ok_or(TransportError::SecretFormat)?;
    let mut url = base.clone();
    url.path_segments_mut().map_err(|()| TransportError::Target)?.push(id).push(token);
    let expected = format!("{}/{id}/{token}", base.path());
    Some(url).filter(|joined| joined.path() == expected).ok_or(TransportError::Target)
}


/// Discord: the target is the fixed prefix, the secret file holds `<id>/<token>` and goes in the path, never in a header.
pub fn send_discord(settings: &TransportSettings, channel: &Channel, message: &Message, host: &str, port: Option<u16>) -> Result<(), TransportError> {
    check_text(message)?;
    let base = https_url(channel)?;
    check_discord_target(&base, host, port).then_some(()).ok_or(TransportError::Target)?;
    let file = channel.secret_file.as_deref().ok_or(TransportError::SecretFormat)?;
    let secret = read_secret(settings, &channel.tenant, file)?;
    let url = discord_post_url(&base, secret.as_str())?;
    post(&build_agent(settings)?, &url, &payload(channel.kind, message)?)
}


/// Every other https kind: a POST with the secret, when there is one, as the bearer token.
pub fn send_bearer(settings: &TransportSettings, channel: &Channel, message: &Message) -> Result<(), TransportError> {
    check_text(message)?;
    let url = https_url(channel)?;
    let mut prepared = payload(channel.kind, message)?;
    if let Some(file) = &channel.secret_file {
        let secret = read_secret(settings, &channel.tenant, file)?;
        prepared
            .headers
            .push(("Authorization", Zeroizing::new(format!("Bearer {}", secret.as_str()))));
    }
    post(&build_agent(settings)?, &url, &prepared)
}


/// The T109 sender for every kind, mail included: the error text is fixed (it never holds the target, a header or a secret) and `notify` reports `sender failed`.
pub fn https_sender(engine: &ReloadEngine<TransportSettings>) -> impl FnMut(&Channel, &Message) -> Result<(), String> + '_ {
    move |channel, message| send_one(&current_config(engine), channel, message).map_err(|error| error.to_string())
}
