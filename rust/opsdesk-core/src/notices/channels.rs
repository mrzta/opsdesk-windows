//! Messages to a phone, a chat or a mailbox: what each service expects, and what is missing in a channel.

use serde_json::{Value, json};

use super::text_of;
use crate::dns::text::ip;
use crate::text::cut;
use crate::text::len;

#[derive(Clone, Copy, PartialEq, Debug)]
enum Service {
    Generic,
    Ntfy,
    Slack,
    Discord,
    Gotify,
    Telegram,
}

/// The service behind an address, so that one field is enough for all of them.
fn detect(url: &str) -> Service {
    let url = url.to_ascii_lowercase();
    let url = url.split('#').next().unwrap_or_default();
    let rest = url.split_once("://").map_or(url, |(_, rest)| rest);
    let (location, query) = rest.split_once('?').unwrap_or((rest, ""));
    let (authority, path) = location.find('/').map_or((location, ""), |at| location.split_at(at));
    let path = path.trim_end_matches('/');
    let host = authority.rsplit('@').next().unwrap_or_default();
    let host = match host.rsplit_once(':') {
        Some((name, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => name,
        _ => host,
    };
    match host {
        "hooks.slack.com" => Service::Slack,
        "discord.com" | "discordapp.com" | "ptb.discord.com" | "canary.discord.com" if path.starts_with("/api/webhooks/") => Service::Discord,
        "api.telegram.org" if path.contains("/bot") && path.ends_with("/sendmessage") => Service::Telegram,
        _ if path.ends_with("/message") && query.contains("token=") => Service::Gotify,
        _ if host == "ntfy.sh" || host.starts_with("ntfy.") || host.contains(".ntfy.") => Service::Ntfy,
        _ => Service::Generic,
    }
}

/// The services count in UTF-16 units, as .NET does.
fn shorten(text: &str, maximum: usize) -> String {
    if len(text) <= maximum { text.to_owned() } else { format!("{}…", cut(text, maximum - 1)) }
}

fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'_' | b'.' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        let hex = |at: usize| bytes.get(at).and_then(|byte| (*byte as char).to_digit(16));
        if bytes[index] == b'%'
            && let (Some(high), Some(low)) = (hex(index + 1), hex(index + 2))
        {
            result.push((high * 16 + low) as u8);
            index += 3;
        } else {
            result.push(bytes[index]);
            index += 1;
        }
    }
    String::from_utf8_lossy(&result).into_owned()
}

fn query_value(url: &str, key: &str) -> Option<String> {
    let query = url.split('#').next()?.split_once('?')?.1;
    let mut pairs = query.split('&').filter_map(|part| part.split_once('='));
    pairs.find(|(name, _)| name.eq_ignore_ascii_case(key)).map(|(_, value)| percent_decode(value))
}

fn post(url: &str, body: &Value) -> Value {
    json!({ "method": "POST", "url": url, "contentType": "application/json", "body": body.to_string() })
}

fn webhook(url: &str, message: &str) -> Value {
    match detect(url) {
        Service::Ntfy => json!({ "method": "POST", "url": url, "contentType": "text/plain", "body": message, "title": "OpsDesk" }),
        Service::Slack => post(url, &json!({ "text": message })),
        Service::Discord => post(url, &json!({ "content": shorten(message, 2000) })),
        Service::Gotify => post(url, &json!({ "title": "OpsDesk", "message": message, "priority": 5 })),
        Service::Telegram => {
            let chat = query_value(url, "chat_id").unwrap_or_default();
            post(url.split(['?', '#']).next().unwrap_or(url), &json!({ "chat_id": chat, "text": shorten(message, 4096) }))
        }
        Service::Generic => post(url, &json!({ "content": message, "text": message })),
    }
}

/// A token without the spaces around it. `Err` when it has spaces or line breaks inside, which would break the request.
fn token(args: &Value) -> Result<&str, ()> {
    let token = text_of(args, "token").trim();
    if token.chars().any(|c| c.is_whitespace() || c.is_control()) { Err(()) } else { Ok(token) }
}

/// The web request that delivers a message, or null when the channel is not complete. Email has none.
pub fn request(args: &Value) -> Value {
    let (url, target, message) = (text_of(args, "url"), text_of(args, "target"), text_of(args, "message"));
    let Ok(token) = token(args) else { return Value::Null };
    let incomplete = target.trim().is_empty() || token.is_empty();
    let mut request = match text_of(args, "kind") {
        "Url" if !url.is_empty() => webhook(url, message),
        "Apprise" if !url.is_empty() => post(url, &json!({ "title": "OpsDesk", "body": message })),
        "Pushover" if !incomplete => {
            // Pushover takes the token in the form, not in a header.
            let form = format!("token={}&user={}&title=OpsDesk&message={}", percent_encode(token), percent_encode(target), percent_encode(message));
            return json!({ "method": "POST", "url": "https://api.pushover.net/1/messages.json", "contentType": "application/x-www-form-urlencoded", "body": form });
        }
        "Matrix" if !incomplete && !url.is_empty() => {
            let home = url.split(['?', '#']).next().unwrap_or_default().trim_end_matches('/');
            let (room, transaction) = (percent_encode(target), percent_encode(text_of(args, "transaction")));
            let address = format!("{home}/_matrix/client/v3/rooms/{room}/send/m.room.message/{transaction}");
            let mut request = post(&address, &json!({ "msgtype": "m.text", "body": message }));
            request["method"] = "PUT".into();
            request
        }
        _ => return Value::Null,
    };
    if !token.is_empty() {
        request["authorization"] = format!("Bearer {token}").into();
    }
    request
}

/// What a channel still needs, or "" when it can be used.
pub fn missing(args: &Value) -> &'static str {
    let empty = |name: &str| text_of(args, name).trim().is_empty();
    match text_of(args, "kind") {
        "Pushover" if empty("target") => "The Pushover user key is missing.",
        "Pushover" if empty("token") => "The Pushover app token is missing.",
        "Matrix" if empty("url") => "The address of the homeserver is missing.",
        "Matrix" if empty("target") => "The room id is missing.",
        "Matrix" if empty("token") => "The access token is missing.",
        "Email" if empty("url") => "The mail server is missing.",
        "Email" if empty("target") => "The recipient is missing.",
        "Url" | "Apprise" if empty("url") => "The address is missing.",
        _ => "",
    }
}

/// "host", "host:port", "[v6]" or "[v6]:port". Without a port it is 587. Null when it is none of these.
pub fn mail_server(server: &str) -> Value {
    let server = server.trim();
    let port = |text: &str| text.parse::<u16>().ok().filter(|port| *port > 0 && text.bytes().all(|b| b.is_ascii_digit()));
    let found = if server.is_empty() || server.contains(|c: char| c == '/' || c.is_whitespace() || c.is_control()) {
        None
    } else if let Some(rest) = server.strip_prefix('[') {
        rest.split_once(']').filter(|(host, _)| ip(host).is_some()).and_then(|(host, rest)| match rest.strip_prefix(':') {
            Some(text) => Some((host, port(text)?)),
            None => rest.is_empty().then_some((host, 587)),
        })
    } else if server.matches(':').count() > 1 {
        // An IPv6 address without brackets cannot have a port.
        ip(server).map(|_| (server, 587))
    } else {
        match server.split_once(':') {
            None => Some((server, 587)),
            Some((host, text)) => port(text).filter(|_| !host.is_empty()).map(|port| (host, port)),
        }
    };
    found.map_or(Value::Null, |(host, port)| json!({ "host": host, "port": port }))
}

/// One line, so a message can never add headers to the mail.
pub fn mail_subject(message: &str) -> String {
    format!("OpsDesk: {}", cut(message.split(['\n', '\r']).next().unwrap_or("").trim(), 80))
}
