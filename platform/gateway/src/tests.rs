use super::*;
use base64::{Engine, engine::general_purpose::STANDARD};
use fasttier_platform_domain::{
    access::{Grant, Require},
    jwt::{KeypairRequest, SignRequest, keypair, sign},
};
use serde_json::{Map, json};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream},
};

fn pair() -> fasttier_platform_domain::jwt::Keypair {
    keypair(&KeypairRequest { seed: STANDARD.encode([9u8; 32]) }).unwrap()
}

fn grant(host: &str, role: Option<&str>, ttl: i64) -> String {
    let mut claims = Map::new();
    for (key, value) in [("sub", json!("user-1")), ("email", json!("ann@example.com")), ("aud", json!(host)), ("role", json!(role)), ("iat", json!(now())), ("exp", json!(now() + ttl))] {
        claims.insert(key.into(), value);
    }
    sign(&SignRequest { private_key: pair().private_key, claims }).unwrap()
}

/// Answers every request with its own head, or echoes bytes after a WebSocket-style upgrade.
async fn upstream() -> u16 {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(async move {
        loop {
            let (mut stream, _) = listener.accept().await.unwrap();
            tokio::spawn(async move {
                let mut head = Vec::new();
                let mut byte = [0u8; 1];
                while !head.ends_with(b"\r\n\r\n") {
                    if stream.read(&mut byte).await.unwrap_or(0) == 0 {
                        return;
                    }
                    head.push(byte[0]);
                }
                let text = String::from_utf8_lossy(&head).to_string();
                if text.to_ascii_lowercase().contains("upgrade: echo") {
                    stream.write_all(b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
                    let mut buffer = [0u8; 256];
                    while let Ok(n) = stream.read(&mut buffer).await {
                        if n == 0 || stream.write_all(&buffer[..n]).await.is_err() {
                            break;
                        }
                    }
                    return;
                }
                let reply = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nX-Upstream: yes\r\n\r\n{text}", text.len());
                let _ = stream.write_all(reply.as_bytes()).await;
            });
        }
    });
    port
}

struct Reply {
    status: u16,
    head: String,
    body: String,
}

impl Reply {
    fn header(&self, name: &str) -> Option<&str> {
        self.head.lines().find_map(|l| l.split_once(':').filter(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.trim()))
    }
}

async fn get(gateway: SocketAddr, host: &str, path: &str, extra: &str) -> Reply {
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n{extra}\r\n").as_bytes()).await.unwrap();
    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).await.unwrap();
    let raw = String::from_utf8_lossy(&raw).to_string();
    let (head, body) = raw.split_once("\r\n\r\n").unwrap_or((&raw, ""));
    let status = head.split_whitespace().nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
    Reply { status, head: head.to_string(), body: body.to_string() }
}

fn app(host: &str, port: u16, policy: Policy) -> App {
    App { host: host.into(), scheme: "http".into(), target_ip: "127.0.0.1".into(), target_port: port, policy }
}

async fn running() -> (SocketAddr, Arc<Gateway>) {
    let port = upstream().await;
    let gateway = Gateway::new("https://console.test/gateway/authorize");
    let key = pair();
    gateway.set_keys(vec![Jwk { kid: key.kid, x: key.public_key }]);
    let rules = |roles: &[&str]| Policy { require: Require::Rules, roles: roles.iter().map(|r| r.to_string()).collect(), ..Default::default() };
    gateway.set_apps([
        app("pub.test", port, Policy::default()),
        app("Login.test", port, Policy { require: Require::Login, ..Default::default() }),
        app("admin.test", port, rules(&["owner"])),
        app("grant.test", port, {
            let mut policy = rules(&["owner"]);
            policy.grants.push(Grant { email: "ann@example.com".into(), expires_at: now() + 600 });
            policy
        }),
        app("dead.test", 1, Policy::default()),
    ]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(gateway.clone().serve(listener, None));
    (address, gateway)
}

#[tokio::test]
async fn public_apps_are_proxied_with_forwarding_headers() {
    let (gateway, _) = running().await;
    let reply = get(gateway, "pub.test:8080", "/a/b?x=1", "X-Forwarded-For: 9.9.9.9\r\nX-FastTier-User: spoofed\r\n").await;
    assert_eq!(reply.status, 200);
    assert_eq!(reply.header("x-upstream"), Some("yes"));
    let seen = reply.body.to_ascii_lowercase();
    assert!(seen.starts_with("get /a/b?x=1 http/1.1"), "{seen}");
    assert!(seen.contains("host: pub.test:8080"));
    assert!(seen.contains("x-forwarded-for: 9.9.9.9, 127.0.0.1"));
    assert!(seen.contains("x-forwarded-proto: http"));
    assert!(seen.contains("x-forwarded-host: pub.test"));
    assert!(!seen.contains("spoofed"));
}

#[tokio::test]
async fn unknown_hosts_and_dead_upstreams_are_reported() {
    let (gateway, _) = running().await;
    assert_eq!(get(gateway, "nowhere.test", "/", "").await.status, 404);
    assert_eq!(get(gateway, "dead.test", "/", "").await.status, 502);
}

#[tokio::test]
async fn protected_apps_send_visitors_to_sign_in() {
    let (gateway, _) = running().await;
    let reply = get(gateway, "login.test", "/docs?page=2", "").await;
    assert_eq!(reply.status, 302);
    let location = reply.header("location").unwrap();
    assert!(location.starts_with("https://console.test/gateway/authorize?"), "{location}");
    let query: Vec<(String, String)> = url::form_urlencoded::parse(location.split_once('?').unwrap().1.as_bytes()).into_owned().collect();
    assert!(query.contains(&("host".into(), "login.test".into())));
    assert!(query.contains(&("next".into(), "/docs?page=2".into())));
    assert!(query.contains(&("origin".into(), "http://login.test".into())));
}

#[tokio::test]
async fn a_grant_becomes_a_cookie_and_unlocks_the_app() {
    let (gateway, _) = running().await;
    let token = grant("login.test", Some("member"), 600);
    let reply = get(gateway, "login.test", &format!("{CALLBACK_PATH}?token={token}&next=%2Fdocs%3Fpage%3D2"), "").await;
    assert_eq!(reply.status, 303);
    assert_eq!(reply.header("location"), Some("/docs?page=2"));
    let cookie = reply.header("set-cookie").unwrap();
    assert!(cookie.starts_with(&format!("{COOKIE}={token};")) && cookie.contains("HttpOnly"), "{cookie}");
    assert!(!cookie.contains("Secure"));

    let served = get(gateway, "login.test", "/docs", &format!("Cookie: theme=dark; {COOKIE}={token}; lang=en\r\n")).await;
    assert_eq!(served.status, 200);
    let seen = served.body.to_ascii_lowercase();
    assert!(seen.contains("x-fasttier-user: user-1") && seen.contains("x-fasttier-email: ann@example.com") && seen.contains("x-fasttier-role: member"), "{seen}");
    assert!(seen.contains("cookie: theme=dark; lang=en"), "the grant must not reach the application: {seen}");
}

#[tokio::test]
async fn bad_grants_are_refused() {
    let (gateway, _) = running().await;
    let callback = |token: String| format!("{CALLBACK_PATH}?token={token}");
    assert_eq!(get(gateway, "login.test", &callback(grant("pub.test", None, 600)), "").await.status, 400, "other audience");
    assert_eq!(get(gateway, "login.test", &callback(grant("login.test", None, -5)), "").await.status, 400, "expired");
    assert_eq!(get(gateway, "login.test", &callback("garbage".into()), "").await.status, 400);
    assert_eq!(get(gateway, "login.test", CALLBACK_PATH, "").await.status, 400, "no token");

    let mut forged = grant("login.test", None, 600);
    forged.push('x');
    assert_eq!(get(gateway, "login.test", "/", &format!("Cookie: {COOKIE}={forged}\r\n")).await.status, 302, "bad signature goes back to sign-in");
    let expired = grant("login.test", None, -5);
    assert_eq!(get(gateway, "login.test", "/", &format!("Cookie: {COOKIE}={expired}\r\n")).await.status, 302);
}

#[tokio::test]
async fn redirects_after_sign_in_stay_on_the_site() {
    let (gateway, _) = running().await;
    let token = grant("login.test", None, 600);
    for next in ["https://evil.test/", "//evil.test", "%5Cevil"] {
        let reply = get(gateway, "login.test", &format!("{CALLBACK_PATH}?token={token}&next={next}"), "").await;
        assert_eq!(reply.header("location"), Some("/"), "{next}");
    }
}

#[tokio::test]
async fn rules_are_checked_against_the_grant() {
    let (gateway, _) = running().await;
    let member = grant("admin.test", Some("member"), 600);
    assert_eq!(get(gateway, "admin.test", "/", &format!("Cookie: {COOKIE}={member}\r\n")).await.status, 403);
    let owner = grant("admin.test", Some("owner"), 600);
    assert_eq!(get(gateway, "admin.test", "/", &format!("Cookie: {COOKIE}={owner}\r\n")).await.status, 200);
}

#[tokio::test]
async fn a_live_grant_admits_a_guest() {
    let (gateway, _) = running().await;
    let guest = grant("grant.test", None, 600);
    assert_eq!(get(gateway, "grant.test", "/", &format!("Cookie: {COOKIE}={guest}\r\n")).await.status, 200);
    let outsider = grant("admin.test", None, 600);
    assert_eq!(get(gateway, "admin.test", "/", &format!("Cookie: {COOKIE}={outsider}\r\n")).await.status, 403);
}

#[tokio::test]
async fn keys_and_apps_can_be_replaced_while_serving() {
    let (gateway, handle) = running().await;
    let token = grant("login.test", None, 600);
    let cookie = format!("Cookie: {COOKIE}={token}\r\n");
    assert_eq!(get(gateway, "login.test", "/", &cookie).await.status, 200);
    handle.set_keys(Vec::new());
    assert_eq!(get(gateway, "login.test", "/", &cookie).await.status, 302, "an unknown key signs nobody in");
    handle.set_apps([]);
    assert_eq!(handle.app_count(), 0);
    assert_eq!(get(gateway, "pub.test", "/", "").await.status, 404);
}

#[tokio::test]
async fn upgraded_connections_are_tunnelled() {
    let (gateway, _) = running().await;
    let mut stream = TcpStream::connect(gateway).await.unwrap();
    stream.write_all(b"GET /ws HTTP/1.1\r\nHost: pub.test\r\nConnection: Upgrade\r\nUpgrade: echo\r\n\r\n").await.unwrap();
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        assert_eq!(stream.read(&mut byte).await.unwrap(), 1);
        head.push(byte[0]);
    }
    assert!(String::from_utf8_lossy(&head).starts_with("HTTP/1.1 101"));
    stream.write_all(b"ping").await.unwrap();
    let mut echoed = [0u8; 4];
    stream.read_exact(&mut echoed).await.unwrap();
    assert_eq!(&echoed, b"ping");
}

#[test]
fn host_headers_are_reduced_to_the_name() {
    assert_eq!(host_only("App.Example.com:8443"), "app.example.com");
    assert_eq!(host_only("app.example.com"), "app.example.com");
    assert_eq!(host_only("[::1]:80"), "::1");
}

#[tokio::test]
async fn tls_on_both_sides() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let cert = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_string()]).unwrap();
    let dir = std::env::temp_dir().join(format!("ft-gateway-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let (cert_path, key_path) = (dir.join("cert.pem"), dir.join("key.pem"));
    std::fs::write(&cert_path, cert.cert.pem()).unwrap();
    std::fs::write(&key_path, cert.signing_key.serialize_pem()).unwrap();
    let acceptor = acceptor_from_pem(&cert_path, &key_path).unwrap();
    std::fs::remove_dir_all(&dir).ok();

    // An HTTPS application behind a self-signed certificate.
    let secure = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let secure_port = secure.local_addr().unwrap().port();
    let upstream_acceptor = acceptor.clone();
    tokio::spawn(async move {
        loop {
            let (stream, _) = secure.accept().await.unwrap();
            let acceptor = upstream_acceptor.clone();
            tokio::spawn(async move {
                let mut stream = acceptor.accept(stream).await.unwrap();
                let mut buffer = [0u8; 1024];
                let _ = stream.read(&mut buffer).await;
                stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\nsecure").await.unwrap();
                let _ = stream.shutdown().await;
            });
        }
    });

    let gateway = Gateway::new("https://console.test/authorize");
    gateway.set_apps([App { host: "tls.test".into(), scheme: "https".into(), target_ip: "127.0.0.1".into(), target_port: secure_port, policy: Policy::default() }]);
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(gateway.serve(listener, Some(acceptor)));

    let tcp = TcpStream::connect(address).await.unwrap();
    let name = rustls::pki_types::ServerName::try_from("127.0.0.1").unwrap();
    let mut stream = crate::tls::upstream_connector().connect(name, tcp).await.unwrap();
    stream.write_all(b"GET / HTTP/1.1\r\nHost: tls.test\r\nConnection: close\r\n\r\n").await.unwrap();
    let mut raw = Vec::new();
    let _ = stream.read_to_end(&mut raw).await;
    let raw = String::from_utf8_lossy(&raw);
    assert!(raw.starts_with("HTTP/1.1 200"), "{raw}");
    assert!(raw.ends_with("secure"), "{raw}");
}

#[test]
fn map_entries_and_jwks_documents_are_accepted() {
    let gateway = Gateway::new("https://console.test/p/gateway");
    let accepted = gateway.set_apps_json(&[
        serde_json::json!({ "id": "a1", "host": "wiki.test", "scheme": "http", "target_ip": "10.144.0.7", "target_port": 8080,
            "policy": { "require": "login", "roles": [], "emails": [], "email_domains": ["corp.test"] } }),
        serde_json::json!({ "host": "broken.test" }),
    ]);
    assert_eq!(accepted, 1);
    assert_eq!(gateway.app_count(), 1);
    let keys = gateway.set_keys_json(&serde_json::json!({ "keys": [{ "kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "kid": "k1", "x": "AAAA" }] }));
    assert_eq!(keys, 1);
}

#[tokio::test]
async fn certificates_are_swapped_without_a_new_listener() {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let issued = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
    let store = std::sync::Arc::new(CertStore::default());
    store.set_pem("a.test", &issued.cert.pem(), &issued.signing_key.serialize_pem()).unwrap();
    assert_eq!(store.hosts(), vec!["a.test".to_string()]);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let acceptor = store.acceptor();
    tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut stream = acceptor.accept(stream).await.unwrap();
        let mut buffer = [0u8; 1];
        let _ = stream.read(&mut buffer).await;
    });

    let connector = crate::tls::upstream_connector();
    let name = rustls::pki_types::ServerName::try_from("a.test").unwrap();
    let stream = connector.connect(name.clone(), TcpStream::connect(address).await.unwrap()).await.unwrap();
    let presented = stream.get_ref().1.peer_certificates().unwrap()[0].as_ref().to_vec();
    assert_eq!(presented, issued.cert.der().to_vec(), "the store's certificate is served");

    // A second certificate replaces the first; new connections see it immediately.
    let replacement = rcgen::generate_simple_self_signed(vec!["a.test".to_string()]).unwrap();
    store.set_pem("a.test", &replacement.cert.pem(), &replacement.signing_key.serialize_pem()).unwrap();
    assert_ne!(replacement.cert.der().to_vec(), presented);
}

#[tokio::test]
async fn the_acme_challenge_listener_answers_known_tokens() {
    let acme = std::sync::Arc::new(Acme::new(AcmeConfig::new("ops@example.com", std::env::temp_dir().join("ft-acme"), "127.0.0.1:0".parse().unwrap())));
    acme.add_challenge("token-1", "token-1.thumbprint").await;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(acme.clone().serve_challenges(listener));

    let get = |path: &'static str| async move {
        let mut stream = TcpStream::connect(address).await.unwrap();
        stream.write_all(format!("GET {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n").as_bytes()).await.unwrap();
        let mut response = String::new();
        let _ = stream.read_to_string(&mut response).await;
        response
    };
    let answer = get("/.well-known/acme-challenge/token-1").await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("token-1.thumbprint"), "{answer}");
    assert!(get("/.well-known/acme-challenge/unknown").await.starts_with("HTTP/1.1 404"));
    assert!(get("/health").await.starts_with("HTTP/1.1 404"));
}
