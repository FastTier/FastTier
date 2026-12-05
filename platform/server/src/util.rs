//! Shared plumbing: errors, dynamic SQL helpers, crypto and request parsing.

use axum::{
    Json,
    body::Bytes,
    http::{HeaderMap, StatusCode},
    response::{IntoResponse, Response},
};
use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use hmac::{Hmac, Mac};
use rand::RngCore;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use sqlx::{Column, Row, SqlitePool, TypeInfo, ValueRef, sqlite::SqliteRow};

pub const ONLINE_WINDOW: i64 = 90;
pub const SESSION_TTL: i64 = 30 * 86400;

#[derive(Debug)]
pub struct ApiError {
    pub status: StatusCode,
    pub code: String,
    pub message: String,
}

pub type Res<T> = Result<T, ApiError>;
pub type Out = Res<(StatusCode, Json<Value>)>;

impl ApiError {
    pub fn new(status: StatusCode, code: &str) -> Self {
        Self { status, code: code.into(), message: code.into() }
    }
    pub fn msg(mut self, message: impl Into<String>) -> Self {
        self.message = message.into();
        self
    }
}

impl std::fmt::Display for ApiError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(formatter, "{} {}", self.status.as_u16(), self.message)
    }
}

impl std::error::Error for ApiError {}

pub fn bad(code: &str) -> ApiError {
    ApiError::new(StatusCode::BAD_REQUEST, code)
}
pub fn forbidden(code: &str) -> ApiError {
    ApiError::new(StatusCode::FORBIDDEN, code)
}
pub fn not_found(code: &str) -> ApiError {
    ApiError::new(StatusCode::NOT_FOUND, code)
}
pub fn conflict(code: &str) -> ApiError {
    ApiError::new(StatusCode::CONFLICT, code)
}
pub fn unauthorized(code: &str) -> ApiError {
    ApiError::new(StatusCode::UNAUTHORIZED, code)
}

impl IntoResponse for ApiError {
    fn into_response(self) -> Response {
        (self.status, Json(json!({ "error": { "code": self.code, "message": self.message } }))).into_response()
    }
}

impl From<sqlx::Error> for ApiError {
    fn from(error: sqlx::Error) -> Self {
        if error.as_database_error().is_some_and(|db| db.message() == "last_owner") {
            return bad("last_owner");
        }
        tracing::error!(%error, "database error");
        ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal").msg("internal error")
    }
}

pub fn ok(value: Value) -> Out {
    Ok((StatusCode::OK, Json(value)))
}
pub fn created(value: Value) -> Out {
    Ok((StatusCode::CREATED, Json(value)))
}

pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

pub fn uuid() -> String {
    uuid::Uuid::new_v4().to_string()
}

// ------------------------------------------------------------------ SQL

pub enum P {
    N,
    I(i64),
    F(f64),
    S(String),
}

impl From<i64> for P {
    fn from(v: i64) -> Self {
        P::I(v)
    }
}
impl From<i32> for P {
    fn from(v: i32) -> Self {
        P::I(v.into())
    }
}
impl From<f64> for P {
    fn from(v: f64) -> Self {
        P::F(v)
    }
}
impl From<&str> for P {
    fn from(v: &str) -> Self {
        P::S(v.into())
    }
}
impl From<String> for P {
    fn from(v: String) -> Self {
        P::S(v)
    }
}
impl From<&String> for P {
    fn from(v: &String) -> Self {
        P::S(v.clone())
    }
}
impl<T: Into<P>> From<Option<T>> for P {
    fn from(v: Option<T>) -> Self {
        v.map_or(P::N, Into::into)
    }
}

#[macro_export]
macro_rules! p {
    ($($x:expr),* $(,)?) => { vec![$($crate::util::P::from($x)),*] };
}

fn bind<'q>(
    mut query: sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>>,
    params: Vec<P>,
) -> sqlx::query::Query<'q, sqlx::Sqlite, sqlx::sqlite::SqliteArguments<'q>> {
    for param in params {
        query = match param {
            P::N => query.bind(Option::<i64>::None),
            P::I(v) => query.bind(v),
            P::F(v) => query.bind(v),
            P::S(v) => query.bind(v),
        };
    }
    query
}

fn row_json(row: &SqliteRow) -> Value {
    let mut map = Map::new();
    for (index, column) in row.columns().iter().enumerate() {
        let value = match row.try_get_raw(index) {
            Ok(raw) if !raw.is_null() => match raw.type_info().name() {
                "INTEGER" | "BOOLEAN" | "INT8" => json!(row.get::<i64, _>(index)),
                "REAL" => json!(row.get::<f64, _>(index)),
                "TEXT" => json!(row.get::<String, _>(index)),
                _ => Value::Null,
            },
            _ => Value::Null,
        };
        map.insert(column.name().to_string(), value);
    }
    Value::Object(map)
}

pub async fn all(pool: &SqlitePool, sql: &str, params: Vec<P>) -> Res<Vec<Value>> {
    let rows = bind(sqlx::query(sql), params).fetch_all(pool).await?;
    Ok(rows.iter().map(row_json).collect())
}

pub async fn first(pool: &SqlitePool, sql: &str, params: Vec<P>) -> Res<Option<Value>> {
    let row = bind(sqlx::query(sql), params).fetch_optional(pool).await?;
    Ok(row.as_ref().map(row_json))
}

pub async fn run(pool: &SqlitePool, sql: &str, params: Vec<P>) -> Res<u64> {
    Ok(bind(sqlx::query(sql), params).execute(pool).await?.rows_affected())
}

pub async fn batch(pool: &SqlitePool, statements: Vec<(&str, Vec<P>)>) -> Res<()> {
    let mut tx = pool.begin().await?;
    for (sql, params) in statements {
        bind(sqlx::query(sql), params).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    Ok(())
}

pub async fn exists(pool: &SqlitePool, sql: &str, params: Vec<P>) -> Res<bool> {
    Ok(first(pool, sql, params).await?.is_some())
}

// --------------------------------------------------------------- Values

pub fn s<'a>(v: &'a Value, key: &str) -> &'a str {
    v[key].as_str().unwrap_or("")
}
pub fn i(v: &Value, key: &str) -> i64 {
    v[key].as_i64().unwrap_or(0)
}
pub fn os(v: &Value, key: &str) -> Option<String> {
    v[key].as_str().map(str::to_string)
}
pub fn json_col(v: &Value, key: &str) -> Value {
    serde_json::from_str(s(v, key)).unwrap_or_else(|_| json!([]))
}

/// Lenient body parsing: anything that is not a JSON object becomes `{}`.
pub fn body(bytes: &Bytes) -> Value {
    match serde_json::from_slice::<Value>(bytes) {
        Ok(v) if v.is_object() => v,
        _ => json!({}),
    }
}

/// Optional string field; empty counts as absent.
pub fn str_opt(b: &Value, key: &str, max: usize) -> Res<Option<String>> {
    match &b[key] {
        Value::Null => Ok(None),
        Value::String(v) if v.is_empty() => Ok(None),
        Value::String(v) if v.chars().count() > max => Err(bad("invalid_request").msg(format!("{key} is too long"))),
        Value::String(v) => Ok(Some(v.clone())),
        _ => Err(bad("invalid_request").msg(format!("{key} must be a string"))),
    }
}

pub fn str_req(b: &Value, key: &str, max: usize) -> Res<String> {
    str_opt(b, key, max)?.ok_or_else(|| bad("invalid_request").msg(format!("{key} is required")))
}

pub fn flag(b: &Value, key: &str) -> Res<Option<i64>> {
    match &b[key] {
        Value::Null => Ok(None),
        Value::Bool(v) => Ok(Some(i64::from(*v))),
        _ => Err(bad("invalid_request").msg(format!("{key} must be a boolean"))),
    }
}

pub fn call_domain(op: &str, input: Value) -> Res<Value> {
    let out: Value = serde_json::from_str(&fasttier_platform_domain::dispatch(op, &input.to_string()))
        .map_err(|_| ApiError::new(StatusCode::INTERNAL_SERVER_ERROR, "internal"))?;
    if let Some(error) = out.get("error").and_then(Value::as_str) {
        return Err(bad("invalid_request").msg(error));
    }
    Ok(out["ok"].clone())
}

// --------------------------------------------------------------- crypto

pub fn sha256_hex(text: &str) -> String {
    sha256_bytes(text.as_bytes())
}

pub fn sha256_bytes(bytes: &[u8]) -> String {
    Sha256::digest(bytes).iter().map(|b| format!("{b:02x}")).collect()
}

pub fn random_token(bytes: usize) -> String {
    let mut buf = vec![0u8; bytes];
    rand::thread_rng().fill_bytes(&mut buf);
    URL_SAFE_NO_PAD.encode(buf)
}

/// Percent-encodes everything except unreserved characters.
pub fn percent_encode(text: &str) -> String {
    text.bytes()
        .map(|byte| match byte {
            b'A'..=b'Z' | b'a'..=b'z' | b'0'..=b'9' | b'-' | b'.' | b'_' | b'~' => (byte as char).to_string(),
            _ => format!("%{byte:02X}"),
        })
        .collect()
}

const ITERATIONS: u32 = 100_000;

fn pbkdf2_sha256(password: &[u8], salt: &[u8], iterations: u32) -> [u8; 32] {
    let base = Hmac::<Sha256>::new_from_slice(password).expect("hmac accepts any key length");
    let mut mac = base.clone();
    mac.update(salt);
    mac.update(&1u32.to_be_bytes());
    let mut u = mac.finalize().into_bytes();
    let mut t = u;
    for _ in 1..iterations {
        let mut mac = base.clone();
        mac.update(&u);
        u = mac.finalize().into_bytes();
        for (a, b) in t.iter_mut().zip(u.iter()) {
            *a ^= b;
        }
    }
    t.into()
}

/// Lowercase md5, matching `ts-md5`'s `Md5.hashStr` in the legacy console.
pub fn md5_hex(text: &str) -> String {
    use md5::{Digest, Md5};
    let mut hasher = Md5::new();
    hasher.update(text.as_bytes());
    hasher.finalize().iter().map(|byte| format!("{byte:02x}")).collect()
}

/// Same format as the Worker (`pbkdf2-sha256$iterations$salt$hash`, base64url).
pub fn hash_password(password: &str) -> String {    let mut salt = [0u8; 16];
    rand::thread_rng().fill_bytes(&mut salt);
    let hash = pbkdf2_sha256(password.as_bytes(), &salt, ITERATIONS);
    format!("pbkdf2-sha256${ITERATIONS}${}${}", URL_SAFE_NO_PAD.encode(salt), URL_SAFE_NO_PAD.encode(hash))
}

pub fn verify_password(password: &str, stored: Option<&str>) -> bool {
    let Some(stored) = stored else { return false };
    // Accounts imported from easytier-web keep their argon2 hash. That console
    // hashed the md5 of the password client-side, so try both spellings.
    if stored.starts_with("$argon2") {
        if password_auth::verify_password(password, stored).is_ok() {
            return true;
        }
        return password_auth::verify_password(md5_hex(password), stored).is_ok();
    }
    let parts: Vec<&str> = stored.split('$').collect();
    let [scheme, iterations, salt, hash] = parts[..] else { return false };
    if scheme != "pbkdf2-sha256" {
        return false;
    }
    let (Ok(iterations), Ok(salt), Ok(expected)) =
        (iterations.parse::<u32>(), URL_SAFE_NO_PAD.decode(salt), URL_SAFE_NO_PAD.decode(hash))
    else {
        return false;
    };
    let actual = pbkdf2_sha256(password.as_bytes(), &salt, iterations);
    actual.len() == expected.len() && actual.iter().zip(&expected).fold(0u8, |d, (a, b)| d | (a ^ b)) == 0
}

pub fn bearer(headers: &HeaderMap) -> Option<String> {
    if let Some(value) = headers.get("authorization").and_then(|v| v.to_str().ok()) {
        if value.len() > 7 && value[..7].eq_ignore_ascii_case("bearer ") {
            return Some(value[7..].trim().to_string());
        }
    }
    let cookie = headers.get("cookie")?.to_str().ok()?;
    cookie
        .split(';')
        .filter_map(|part| part.trim().strip_prefix("ft_session="))
        .map(str::to_string)
        .next()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pbkdf2_matches_rfc7914_style_vector() {
        // PBKDF2-HMAC-SHA256("passwd", "salt", c=1, dkLen=32), RFC 7914 section 11 prefix.
        let out = pbkdf2_sha256(b"passwd", b"salt", 1);
        let hex: String = out.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(hex, "55ac046e56e3089fec1691c22544b605f94185216dde0465e68b9d57c20dacbc");
    }

    /// Produced by the Worker's `hashPassword("portable-secret")`.
    #[test]
    fn verifies_worker_generated_hash() {
        let stored = "pbkdf2-sha256$100000$o4r71hjwa5GNYKsFAwRmRg$3rYTPV3ZUwp1g0qWOBNVsaImtTRbu8J-2GFsxpCI0pc";
        assert!(verify_password("portable-secret", Some(stored)));
        assert!(!verify_password("other", Some(stored)));
    }

    #[test]
    fn accepts_argon2_hashes_from_the_legacy_import() {
        let stored = password_auth::generate_hash("legacy-secret");
        assert!(verify_password("legacy-secret", Some(&stored)));
        let md5 = password_auth::generate_hash(md5_hex("legacy-secret"));
        assert!(verify_password("legacy-secret", Some(&md5)), "the old console hashed md5 first");
        assert!(!verify_password("other", Some(&stored)));
        assert_eq!(md5_hex("abc"), "900150983cd24fb0d6963f7d28e17f72");
    }

    #[test]
    fn password_round_trip() {
        let stored = hash_password("correct-horse");
        assert!(verify_password("correct-horse", Some(&stored)));
        assert!(!verify_password("wrong", Some(&stored)));
        assert!(!verify_password("x", None));
    }
}
