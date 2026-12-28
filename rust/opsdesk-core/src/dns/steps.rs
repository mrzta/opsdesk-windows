//! Operations that need DNS lookups or web requests. The caller runs what an operation asks for and calls it again with
//! every reply so far, so the operation itself stays a plain function without network access.

use serde_json::{Value, json};

use super::text::same;
use super::{Failure, items, optional, text_of};

pub enum Stop {
    /// The caller has to run these lookups or this web request first.
    Ask(Value),
    /// A lookup threw. The caller stops asking, and the operation may return what it has.
    Lost,
    Rejected(Failure),
}

impl From<Failure> for Stop {
    fn from(failure: Failure) -> Self {
        Stop::Rejected(failure)
    }
}

pub type Step<T> = std::result::Result<T, Stop>;

/// `{"result": …}` when finished, otherwise what the caller has to run.
pub fn finish(step: Step<Value>) -> super::Result<Value> {
    match step {
        Ok(value) => Ok(json!({ "result": value })),
        Err(Stop::Ask(value)) => Ok(value),
        Err(Stop::Lost) => Err(Failure::operation("A DNS lookup failed.")),
        Err(Stop::Rejected(failure)) => Err(failure),
    }
}

/// One DNS result.
#[derive(Clone)]
pub struct Answer {
    pub status: i64,
    pub error: Option<String>,
    pub authenticated: bool,
    pub answers: Vec<(String, String)>,
}

impl Answer {
    pub fn read(reply: &Value) -> Self {
        Answer {
            status: reply["status"].as_i64().unwrap_or(-1),
            error: optional(reply, "error").map(str::to_owned),
            authenticated: reply["authenticatedData"] == true,
            answers: items(reply, "answers").iter().map(|a| (text_of(a, "type").to_owned(), text_of(a, "data").to_owned())).collect(),
        }
    }

    pub fn failed(error: &str) -> Self {
        Answer { status: -1, error: Some(error.to_owned()), authenticated: false, answers: Vec::new() }
    }

    pub fn of_type<'a>(&'a self, kind: &'a str) -> impl Iterator<Item = &'a str> {
        self.answers.iter().filter(move |(found, _)| same(found, kind)).map(|(_, data)| data.as_str())
    }
}

pub struct Query {
    pub name: String,
    pub kind: &'static str,
    pub resolver: Option<String>,
}

pub fn query(name: impl Into<String>, kind: &'static str) -> Query {
    Query { name: name.into(), kind, resolver: None }
}

pub struct Steps<'a> {
    replies: &'a [Value],
    used: usize,
}

impl<'a> Steps<'a> {
    pub fn new(args: &'a Value) -> Self {
        Steps { replies: items(args, "replies"), used: 0 }
    }

    fn next(&mut self) -> Step<&'a Value> {
        let reply = &self.replies[self.used];
        self.used += 1;
        if reply["lost"] == true { Err(Stop::Lost) } else { Ok(reply) }
    }

    fn waiting(&self, wanted: usize) -> bool {
        let known = &self.replies[self.used..];
        known.len() < wanted && known.last().is_none_or(|last| last["lost"] != true)
    }

    /// Makes sure these lookups have run; `take` then reads them one by one.
    pub fn prepare(&self, queries: &[Query]) -> Step<()> {
        if !self.waiting(queries.len()) {
            return Ok(());
        }
        let list: Vec<Value> =
            queries.iter().map(|q| json!({ "name": q.name, "type": q.kind, "resolver": q.resolver })).collect();
        Err(Stop::Ask(json!({ "queries": list })))
    }

    pub fn take(&mut self) -> Step<Answer> {
        self.next().map(Answer::read)
    }

    pub fn fetch(&mut self, request: Value) -> Step<&'a Value> {
        if self.waiting(1) {
            return Err(Stop::Ask(json!({ "fetch": request })));
        }
        self.next()
    }
}

pub fn is_redirect(status: i64) -> bool {
    matches!(status, 300..=303 | 307 | 308)
}

pub fn is_success(status: i64) -> bool {
    (200..300).contains(&status)
}

/// The unreserved characters stay, everything else becomes `%XX`.
pub fn escape(value: &str) -> String {
    let mut text = String::new();
    for byte in value.bytes() {
        if byte.is_ascii_alphanumeric() || b"-._~".contains(&byte) {
            text.push(byte as char);
        } else {
            text.push_str(&format!("%{byte:02X}"));
        }
    }
    text
}
