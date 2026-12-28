//! The one way C# calls a module: an operation name and JSON arguments in, `{"ok": …}` or `{"error": …}` out.

use std::os::raw::c_char;
use std::ptr;

use serde_json::{Value, json};

use crate::{input_text, return_text};

/// A rejected argument (`param` set, becomes an ArgumentException) or a failed operation.
#[derive(Debug)]
pub struct Failure {
    param: Option<&'static str>,
    message: String,
    range: bool,
}

impl Failure {
    pub fn argument(param: &'static str, message: &str) -> Self {
        Failure { param: Some(param), message: message.to_owned(), range: false }
    }
    pub fn operation(message: &str) -> Self {
        Failure { param: None, message: message.to_owned(), range: false }
    }
}

pub type Result<T> = std::result::Result<T, Failure>;

/// Text property, or "" when missing or null.
pub fn text_of<'a>(value: &'a Value, name: &str) -> &'a str {
    value[name].as_str().unwrap_or("")
}

pub fn optional<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    value[name].as_str()
}

pub fn items<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    value[name].as_array().map_or(&[], Vec::as_slice)
}

pub fn respond(operation: &str, args: &str, call: impl FnOnce(&str, &Value) -> Result<Value>) -> Value {
    let result = serde_json::from_str::<Value>(args)
        .map_err(|error| Failure::operation(&format!("Invalid arguments: {error}")))
        .and_then(|args| call(operation, &args));
    match result {
        Ok(value) => json!({ "ok": value }),
        Err(failure) if failure.range => json!({ "error": failure.message, "param": failure.param, "range": true }),
        Err(failure) => json!({ "error": failure.message, "param": failure.param }),
    }
}

pub fn export(operation: *const c_char, args: *const c_char, call: impl FnOnce(&str, &Value) -> Result<Value>) -> *mut c_char {
    let (Some(operation), Some(args)) = (input_text(operation), input_text(args)) else {
        return ptr::null_mut();
    };
    return_text(&respond(&operation, &args, call).to_string())
}
