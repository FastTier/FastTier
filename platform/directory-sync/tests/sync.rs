//! Runs the sync against the real Rust platform server.

use fasttier_directory_sync::{
    Entry, Summary,
    platform::{AddOutcome, PlatformClient},
    sync,
};
use fasttier_platform_server::{App, open, router};
use serde_json::{Value, json};

async fn start() -> (String, String, String) {
    let _ = rustls::crypto::ring::default_provider().install_default();
    let pool = open(":memory:").await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, router(App { pool, backend: "rust" })).await.unwrap() });
    let http = reqwest::Client::new();
    let api = format!("{url}/api/platform/v1");
    let admin: Value = http
        .post(format!("{api}/auth/register"))
        .json(&json!({ "username": "admin", "password": "correct-horse" }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let token = admin["token"].as_str().unwrap().to_string();
    let org: Value = http.post(format!("{api}/orgs")).bearer_auth(&token).json(&json!({ "name": "Acme", "slug": "acme" })).send().await.unwrap().json().await.unwrap();
    (url, token, org["id"].as_str().unwrap().to_string())
}

#[tokio::test(flavor = "multi_thread")]
async fn mirrors_a_directory_and_is_idempotent() {
    let (url, token, org) = start().await;
    let client = PlatformClient::new(&url, &token, &org).unwrap();
    assert_eq!(client.add_member(&Entry::new("bob@example.com", None), "member").await.unwrap(), AddOutcome::Created);
    assert_eq!(client.add_member(&Entry::new("BOB@example.com", None), "member").await.unwrap(), AddOutcome::AlreadyMember);

    let entries = [
        Entry::new("bob@example.com", None),
        Entry::new("Alice@Example.com", Some("Alice".into())),
        Entry::new("alice@example.com", None),
        Entry::new("not-an-email", None),
    ];
    let summary = sync(&client, "member", &entries, false).await.unwrap();
    assert_eq!(summary, Summary { seen: 4, created: 1, skipped: 2, invalid: 1, dry_run: false });

    let again = sync(&client, "member", &entries, false).await.unwrap();
    assert_eq!((again.created, again.skipped, again.invalid), (0, 3, 1), "a second run writes nothing");
    assert!(client.member_emails().await.unwrap().contains(&"alice@example.com".to_string()));

    let dry = sync(&client, "member", &[Entry::new("carol@example.com", None)], true).await.unwrap();
    assert_eq!((dry.created, dry.dry_run), (1, true));
    assert!(!client.member_emails().await.unwrap().contains(&"carol@example.com".to_string()), "dry runs do not write");
}

#[tokio::test(flavor = "multi_thread")]
async fn rejects_a_bad_token_or_organisation() {
    let (url, token, org) = start().await;
    let wrong = PlatformClient::new(&url, "nope", &org).unwrap();
    let error = wrong.member_emails().await.unwrap_err().to_string();
    assert!(error.contains("401"), "{error}");
    let missing = PlatformClient::new(&url, &token, "missing-org").unwrap();
    let error = missing.member_emails().await.unwrap_err().to_string();
    assert!(error.contains("404"), "{error}");
}
