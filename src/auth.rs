//! Web login: HMAC-signed session cookie, bcrypt password verification and
//! credential persistence. Design referenced from pigallery2-rust `auth.rs`
//! (sessions are `base64url(payload).base64url(HMAC-SHA256(secret, payload))`
//! stored in an HttpOnly cookie; passwords are bcrypt `$2a$` hashes).

use std::fs;
use std::sync::{Mutex, OnceLock};
use std::time::{SystemTime, UNIX_EPOCH};

use crate::bcrypt;
use crate::common::*;
use crate::crypto;

pub(crate) const COOKIE_SESSION: &str = "homelab-session";
const SESSION_TTL_MS: i64 = 7 * 24 * 3600 * 1000;
const DEFAULT_USER: &str = "admin";
const DEFAULT_PASSWORD: &str = "admin";

pub(crate) struct AuthUser {
    pub(crate) name: String,
    pub(crate) hash: String,
}

pub(crate) struct AuthStore {
    pub(crate) users: Vec<AuthUser>,
    pub(crate) secret: String,
}

static AUTH: OnceLock<Mutex<AuthStore>> = OnceLock::new();
static AUTH_PATH_G: OnceLock<String> = OnceLock::new();

pub(crate) fn auth_path(data_path: &str) -> String {
    match data_path.strip_suffix(".json") {
        Some(base) => format!("{}.auth.json", base),
        None => format!("{}.auth.json", data_path),
    }
}

pub(crate) fn now_ms() -> i64 {
    SystemTime::now().duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Loads `<data>.auth.json` or creates it with the default `admin/admin` account
/// and a random per-install HMAC secret.
pub(crate) fn init(data_path: &str) {
    let path = auth_path(data_path);
    let store = fs::read_to_string(&path).ok()
        .and_then(|c| parse_json(&c))
        .map(|v| {
            let users = v.get("users").and_then(|u| u.as_arr())
                .map(|arr| arr.iter().filter_map(|u| {
                    let name = json_str(u, "name");
                    let hash = json_str(u, "hash");
                    if name.is_empty() || hash.is_empty() { None } else {
                        Some(AuthUser { name, hash })
                    }
                }).collect()).unwrap_or_default();
            let secret = json_str(&v, "secret");
            AuthStore { users, secret }
        });
    let store = match store {
        Some(s) if !s.users.is_empty() && !s.secret.is_empty() => s,
        _ => {
            let mut s = store.unwrap_or(AuthStore { users: Vec::new(), secret: String::new() });
            if s.users.is_empty() {
                // First run: default account admin / admin (prompted on the login page).
                s.users.push(AuthUser {
                    name: DEFAULT_USER.to_string(),
                    hash: bcrypt::hash_password(DEFAULT_PASSWORD, 10).unwrap_or_default(),
                });
            }
            if s.secret.is_empty() {
                s.secret = crypto::hex(&crypto::random_bytes(32));
            }
            let _ = fs::write(&path, auth_json(&s));
            s
        }
    };
    let _ = AUTH.set(Mutex::new(store));
}

fn auth_json(s: &AuthStore) -> String {
    let users: Vec<String> = s.users.iter()
        .map(|u| format!("{{\"name\":\"{}\",\"hash\":\"{}\"}}", json_esc(&u.name), json_esc(&u.hash)))
        .collect();
    format!("{{\"users\":[{}],\"secret\":\"{}\"}}", users.join(","), json_esc(&s.secret))
}

fn store() -> std::sync::MutexGuard<'static, AuthStore> {
    AUTH.get().expect("auth store not initialised").lock().unwrap()
}

fn save() {
    let path = AUTH_PATH_G.get().cloned().unwrap_or_default();
    if path.is_empty() { return; }
    let _ = fs::write(&path, auth_json(&store()));
}

pub(crate) fn make_token(user: &str) -> String {
    let exp = now_ms() + SESSION_TTL_MS;
    let payload = format!("{{\"user\":\"{}\",\"exp\":{}}}", json_esc(user), exp);
    let payload = crypto::base64url_encode(payload.as_bytes());
    let sig = crypto::base64url_encode(&crypto::hmac_sha256(store().secret.as_bytes(), payload.as_bytes()));
    format!("{}.{}", payload, sig)
}

/// Returns the authenticated user name for a valid, unexpired token.
pub(crate) fn parse_token(token: &str) -> Option<String> {
    let (payload, sig) = token.split_once('.')?;
    let expected = crypto::base64url_encode(&crypto::hmac_sha256(store().secret.as_bytes(), payload.as_bytes()));
    if !crypto::constant_time_eq(sig.as_bytes(), expected.as_bytes()) {
        return None;
    }
    let bytes = crypto::base64url_decode(payload)?;
    let v = parse_json(&String::from_utf8_lossy(&bytes))?;
    let exp = v.get("exp")?.as_i64()?;
    if exp < now_ms() { return None; }
    let user = v.get("user")?.as_str()?.to_string();
    if store().users.iter().any(|u| u.name == user) { Some(user) } else { None }
}

/// Extracts the session cookie value from a raw `Cookie:` header.
pub(crate) fn cookie_token(header: &str) -> Option<String> {
    for part in header.split(';') {
        let part = part.trim();
        if let Some((k, v)) = part.split_once('=') {
            if k.trim() == COOKIE_SESSION {
                return Some(v.trim().to_string());
            }
        }
    }
    None
}

pub(crate) fn current_user(cookie_header: &str) -> Option<String> {
    cookie_token(cookie_header).and_then(|t| parse_token(&t))
}

pub(crate) fn cookie_for(user: &str) -> String {
    format!("{}={}; Path=/; HttpOnly; SameSite=Lax; Max-Age={}", COOKIE_SESSION, make_token(user), SESSION_TTL_MS / 1000)
}

pub(crate) fn clear_cookie() -> String {
    format!("{}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0", COOKIE_SESSION)
}

/// Verifies credentials; returns the user name on success.
pub(crate) fn verify_login(user: &str, password: &str) -> Option<String> {
    let user = user.trim();
    if user.is_empty() || password.is_empty() { return None; }
    let guard = store();
    let found = match guard.users.iter().find(|u| u.name == user) {
        Some(u) => u,
        None => return None,
    };
    if bcrypt::verify(password, &found.hash) {
        Some(found.name.clone())
    } else {
        None
    }
}

pub(crate) fn change_password(user: &str, old: &str, new: &str) -> Result<(), String> {
    if verify_login(user, old).is_none() { return Err("原密码不正确".into()); }
    let trimmed = new.trim();
    if trimmed.len() < 4 { return Err("新密码至少 4 位".into()); }
    if trimmed.len() > 72 { return Err("新密码过长（bcrypt 上限 72 字节）".into()); }
    let hash = bcrypt::hash_password(trimmed, 10)?;
    let mut s = store();
    match s.users.iter_mut().find(|u| u.name == user) {
        Some(u) => { u.hash = hash; }
        None => return Err("用户不存在".into()),
    }
    drop(s);
    save();
    Ok(())
}

pub(crate) fn track_path(data_path: &str) {
    let _ = AUTH_PATH_G.set(auth_path(data_path));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bcrypt_roundtrip() {
        let h = bcrypt::hash_password("s3cret", 4).unwrap();
        assert!(bcrypt::verify("s3cret", &h));
        assert!(!bcrypt::verify("wrong", &h));
    }

    #[test]
    fn token_roundtrip() {
        let _ = AUTH.set(Mutex::new(AuthStore {
            users: vec![AuthUser { name: "admin".into(), hash: String::new() }],
            secret: "test-secret".into(),
        }));
        let t = make_token("admin");
        assert_eq!(parse_token(&t).as_deref(), Some("admin"));
        // tampering invalidates the signature
        let tampered = format!("{}.bad", t.split_once('.').unwrap().0);
        assert!(parse_token(&tampered).is_none());
        assert!(parse_token("garbage.token").is_none());
    }

    #[test]
    fn cookie_parsing() {
        let header = "foo=bar; homelab-session=abc.def; x=1";
        assert_eq!(cookie_token(header).as_deref(), Some("abc.def"));
        assert!(cookie_token("other=1").is_none());
    }
}
