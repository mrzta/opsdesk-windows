//! sudo/doas wrapping and staged scripts, so secrets never reach a sudo or doas argv.

use crate::{input_text, return_text, shell_quote};
use std::os::raw::{c_char, c_int};
use std::ptr;

const STAGED_MARKER: &str = "#!opsdesk-staged\n";
/// Must match `Kubectl.SudoPromptPreamble` on the C# side.
const KUBECTL_SUDO_PREAMBLE: &str = "SUDO=\"sudo -S -p ''\"\n";
const SUDO_PROMPT_SHAPE: &str = "; else sudo -S -p '' bash -c 'exec 0</dev/null";

const MODE_SUDO_NO_PASS: c_int = 1;
const MODE_SUDO_PROMPT: c_int = 2;
const MODE_DOAS: c_int = 3;

pub(crate) fn wrap(command: &str, mode: c_int) -> String {
    let command = command.replace("\r\n", "\n");
    if command.trim().is_empty() {
        return command;
    }
    let quoted = shell_quote(&command);
    let elevated = match mode {
        MODE_SUDO_NO_PASS => format!("sudo -n bash -c {quoted}"),
        // sudo -S reads stdin only when it asks for a password. Otherwise the password line would
        // stay unread and reach the elevated script, so that script drops stdin first.
        MODE_SUDO_PROMPT => format!(
            "sudo -S -p '' bash -c {}",
            shell_quote(&format!("exec 0</dev/null\n{command}"))
        ),
        MODE_DOAS => format!("doas -n bash -c {quoted}"),
        _ => return command,
    };
    format!("if [ \"$(id -u)\" -eq 0 ]; then bash -c {quoted}; else {elevated}; fi")
}

/// Marks a script to be uploaded and run from a file, so its contents never reach an argv.
pub(crate) fn staged(script: &str) -> String {
    format!("{STAGED_MARKER}{}", script.replace("\r\n", "\n"))
}

/// Matches only the exact shape `wrap` emits, so text that merely mentions sudo never gets the password.
fn needs_sudo_stdin(command: &str, mode: c_int) -> bool {
    mode == MODE_SUDO_PROMPT
        && (command.contains(SUDO_PROMPT_SHAPE) || command.starts_with(KUBECTL_SUDO_PREAMBLE))
}

fn is_sudo_auth_failure(exit_code: c_int, stderr: &str) -> bool {
    let stderr = stderr.to_ascii_lowercase();
    exit_code != 0
        && [
            "incorrect password",
            "sorry, try again",
            "a password is required",
            "doas: authorization required",
            "doas: operation not permitted",
        ]
        .iter()
        .any(|text| stderr.contains(text))
}

fn staged_run_command(remote_path: &str, mode: c_int) -> String {
    let path = shell_quote(remote_path);
    let cleanup = shell_quote(&format!("rm -f -- {path}"));
    format!(
        "trap {cleanup} EXIT HUP INT TERM; {}; exit $?",
        wrap(&format!("bash {path}"), mode)
    )
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_elevate(command: *const c_char, mode: c_int) -> *mut c_char {
    input_text(command).map_or(ptr::null_mut(), |command| return_text(&wrap(&command, mode)))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_needs_sudo_stdin(command: *const c_char, mode: c_int) -> c_int {
    input_text(command).is_some_and(|command| needs_sudo_stdin(&command, mode)) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_is_sudo_auth_failure(exit_code: c_int, stderr: *const c_char) -> c_int {
    input_text(stderr).is_some_and(|stderr| is_sudo_auth_failure(exit_code, &stderr)) as c_int
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_wrap_staged(script: *const c_char) -> *mut c_char {
    input_text(script).map_or(ptr::null_mut(), |script| return_text(&staged(&script)))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_is_staged(command: *const c_char) -> c_int {
    input_text(command).is_some_and(|command| command.starts_with(STAGED_MARKER)) as c_int
}

/// Null when the command is not staged.
#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_staged_body(command: *const c_char) -> *mut c_char {
    input_text(command)
        .and_then(|command| command.strip_prefix(STAGED_MARKER).map(return_text))
        .unwrap_or(ptr::null_mut())
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_stage_command(byte_count: c_int) -> *mut c_char {
    return_text(&format!(
        "umask 077; f=$(mktemp \"${{TMPDIR:-/tmp}}/opsdesk.XXXXXXXX\") && head -c {byte_count} > \"$f\" && printf '%s\\n' \"$f\""
    ))
}

#[unsafe(no_mangle)]
pub extern "C" fn opsdesk_build_staged_run_command(
    remote_path: *const c_char,
    mode: c_int,
) -> *mut c_char {
    input_text(remote_path).map_or(ptr::null_mut(), |path| {
        return_text(&staged_run_command(&path, mode))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_wrapped_shape_gets_the_password() {
        assert!(needs_sudo_stdin(&wrap("id", 2), 2));
        assert!(!needs_sudo_stdin(&wrap("id", 1), 2));
        assert!(!needs_sudo_stdin(&wrap("id", 2), 1));
        assert!(!needs_sudo_stdin("echo sudo -S -p ''", 2));
        assert!(needs_sudo_stdin("SUDO=\"sudo -S -p ''\"\nkubectl get po", 2));
    }

    #[test]
    fn staged_run_removes_the_file_and_keeps_the_exit_code() {
        let command = staged_run_command("/tmp/opsdesk.abc", 0);
        assert!(command.starts_with("trap 'rm -f -- "));
        assert!(command.ends_with("; bash '/tmp/opsdesk.abc'; exit $?"));
    }

    #[test]
    fn auth_failures_need_a_failed_exit_code() {
        assert!(is_sudo_auth_failure(1, "Sorry, try again."));
        assert!(!is_sudo_auth_failure(0, "Sorry, try again."));
        assert!(!is_sudo_auth_failure(1, "No such file"));
    }
}
