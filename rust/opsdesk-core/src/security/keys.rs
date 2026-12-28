//! Keys that may sign in to a host. Only the public part and its fingerprint are ever kept.

use std::sync::LazyLock;

use regex::Regex;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use super::{Failure, Result, text_of};
use crate::shell_quote;
use crate::text::{base64, has, tokens, unbase64};

const TYPES: [&str; 8] = [
    "ssh-rsa", "ssh-dss", "ssh-ed25519", "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384", "ecdsa-sha2-nistp521",
    "sk-ssh-ed25519@openssh.com", "sk-ecdsa-sha2-nistp256@openssh.com", // allowlist: OpenSSH algorithm names
];

/// Type, key data and comment of an authorized_keys line. Options in front of the type are allowed.
fn read(line: &str) -> Option<(&str, Vec<u8>, String)> {
    let parts = tokens(line);
    if parts.first()?.starts_with('#') {
        return None;
    }
    let at = parts.iter().position(|part| TYPES.contains(part))?;
    Some((parts[at], unbase64(parts.get(at + 1)?)?, parts[at + 2..].join(" ")))
}

fn fingerprint(blob: &[u8]) -> String {
    format!("SHA256:{}", base64(&Sha256::digest(blob)).trim_end_matches('='))
}

/// Reads one length-prefixed field of an SSH key.
fn field<'a>(blob: &mut &'a [u8]) -> Option<&'a [u8]> {
    let (length, rest) = blob.split_first_chunk::<4>()?;
    let (value, rest) = rest.split_at_checked(u32::from_be_bytes(*length) as usize)?;
    *blob = rest;
    Some(value)
}

/// The size of an RSA key: its third field is the modulus.
fn rsa_bits(mut blob: &[u8]) -> Option<usize> {
    field(&mut blob)?;
    field(&mut blob)?;
    let modulus = field(&mut blob)?;
    let start = modulus.iter().position(|byte| *byte != 0)?;
    Some((modulus.len() - start) * 8 - modulus[start].leading_zeros() as usize)
}

pub fn parse(user: &str, line: &str) -> Option<Value> {
    let (kind, blob, comment) = read(line)?;
    let bits = if kind == "ssh-rsa" { rsa_bits(&blob).unwrap_or(0) } else { 0 };
    let mut flags = Vec::new();
    if kind == "ssh-dss" {
        flags.push("DSA is no longer safe");
    }
    if (1..2048).contains(&bits) {
        flags.push("too short, use at least 2048 bits");
    }
    if comment.is_empty() {
        flags.push("no name, so nobody can tell whose key it is");
    }
    let kind = kind.split('@').next().unwrap_or(kind);
    let kind = if bits > 0 { format!("{kind} {bits}") } else { kind.to_owned() };
    Some(json!({ "user": user, "type": kind, "fingerprint": fingerprint(&blob), "comment": comment, "flags": flags }))
}

/// Whether a key matches what someone typed: a pasted public key, a fingerprint, or part of a name.
pub fn matches(key: &Value, host: &str, query: &str) -> bool {
    if let Some((_, blob, _)) = read(query) {
        return text_of(key, "fingerprint") == fingerprint(&blob);
    }
    let query = query.trim();
    query.is_empty() || ["fingerprint", "comment", "user", "type"].iter().any(|name| has(text_of(key, name), query)) || has(host, query)
}

static USER: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^[A-Za-z_][A-Za-z0-9_.-]{0,31}\z").unwrap());
static FINGERPRINT: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"^SHA256:[A-Za-z0-9+/]{20,64}\z").unwrap());

/// Removes one key by its fingerprint. The file is only written when the key was found, and the previous one is kept.
pub fn remove_script(user: &str, fingerprint: &str) -> Result<String> {
    if !USER.is_match(user) {
        return Err(Failure::argument("user", "This user name is not supported."));
    }
    if !FINGERPRINT.is_match(fingerprint) {
        return Err(Failure::argument("fingerprint", "This is not a SHA256 fingerprint."));
    }
    let script = r#"set -e
umask 077
user=USER; want=FINGERPRINT
home=$(getent passwd "$user" | cut -d: -f6)
f="$home/.ssh/authorized_keys"
[ -n "$home" ] && [ -f "$f" ] && [ ! -L "$f" ] || { echo "$user has no authorized_keys file that can be changed." >&2; exit 1; }
command -v ssh-keygen >/dev/null 2>&1 || { echo 'ssh-keygen is not installed on this host.' >&2; exit 1; }
new=$(mktemp); trap 'rm -f -- "$new"' EXIT
removed=0
while IFS= read -r line || [ -n "$line" ]; do
  fp=$(printf '%s\n' "$line" | ssh-keygen -lf - 2>/dev/null | awk '{print $2; exit}')
  if [ "$fp" = "$want" ]; then removed=$((removed+1)); else printf '%s\n' "$line"; fi
done < "$f" > "$new"
[ "$removed" -gt 0 ] || { echo "The key is not in $f any more. Nothing was changed." >&2; exit 1; }
cp -p -- "$f" "$f.opsdesk.bak"
cat "$new" > "$f"
echo "Removed the key. The previous file is $f.opsdesk.bak""#;
    Ok(script.replacen("USER", &shell_quote(user), 1).replacen("FINGERPRINT", &shell_quote(fingerprint), 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    const ED25519: &str = "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl"; // allowlist: public test key

    fn rsa(bits: usize) -> String {
        let mut blob = vec![0, 0, 0, 7];
        blob.extend(b"ssh-rsa");
        blob.extend([0, 0, 0, 3, 1, 0, 1]);
        blob.extend(((bits / 8 + 1) as u32).to_be_bytes());
        blob.push(0);
        blob.extend(vec![0x80; bits / 8]);
        format!("ssh-rsa {}", base64(&blob))
    }

    #[test]
    fn keys_are_read_with_their_weak_points() {
        let weak = parse("root", &rsa(1024)).unwrap();
        assert_eq!((&weak["type"], weak["flags"].as_array().unwrap().len()), (&json!("ssh-rsa 1024"), 2));
        let strong = parse("root", &format!("{} me@laptop", rsa(2048))).unwrap();
        assert_eq!((&strong["type"], &strong["flags"]), (&json!("ssh-rsa 2048"), &json!([])));
        let limited = parse("root", &format!("from=\"192.0.2.0/24\",command=\"a b\" {ED25519} admin")).unwrap();
        assert_eq!((&limited["type"], &limited["comment"]), (&json!("ssh-ed25519"), &json!("admin")));
        for bad in ["", "# note", "garbage line", "ssh-ed25519", "ssh-ed25519 !!!!", "ssh-rsa AAAA"] {
            assert!(parse("u", bad).is_none_or(|key| key["type"] == "ssh-rsa"), "{bad}");
        }
    }

    #[test]
    fn a_key_is_found_by_paste_fingerprint_or_name() {
        let key = parse("admin", &format!("{ED25519} alice@laptop")).unwrap();
        let fingerprint = text_of(&key, "fingerprint").to_owned();
        for query in ["", &format!("{ED25519} other"), &fingerprint, &fingerprint[7..20], "ALICE", "web-01"] {
            assert!(matches(&key, "web-01", query), "{query}");
        }
        assert!(!matches(&key, "web-01", "bob") && !matches(&key, "web-01", &rsa(1024)));
    }

    #[test]
    fn only_safe_names_reach_the_script() {
        let fingerprint = "SHA256:abcdefghijklmnopqrstuvwxyz0123456789ABCDEFG";
        assert!(remove_script("root", fingerprint).unwrap().contains("user='root'; want='SHA256:"));
        for (user, print) in [("a;id", fingerprint), ("", fingerprint), ("root", "SHA256:$(id)"), ("root\n", fingerprint), ("root", "x")] {
            assert!(remove_script(user, print).is_err());
        }
    }
}
