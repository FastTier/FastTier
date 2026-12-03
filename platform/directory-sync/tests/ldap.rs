//! Optional check against a real directory.
//!
//!   FASTTIER_LDAP_TEST_URL=ldaps://… FASTTIER_LDAP_TEST_BIND_DN=… \
//!   FASTTIER_LDAP_TEST_PASSWORD=… FASTTIER_LDAP_TEST_BASE_DN=… \
//!   cargo test -p fasttier-directory-sync -- --ignored

use fasttier_directory_sync::ldap;

#[tokio::test]
#[ignore = "needs FASTTIER_LDAP_TEST_* pointing at a real directory"]
async fn reads_people_from_a_real_directory() {
    let var = |key: &str| std::env::var(key).unwrap_or_else(|_| panic!("{key} is required"));
    let mut config = ldap::Config::new(
        var("FASTTIER_LDAP_TEST_URL"),
        var("FASTTIER_LDAP_TEST_BIND_DN"),
        var("FASTTIER_LDAP_TEST_PASSWORD"),
        var("FASTTIER_LDAP_TEST_BASE_DN"),
    );
    if let Ok(filter) = std::env::var("FASTTIER_LDAP_TEST_FILTER") {
        config.filter = filter;
    }
    let entries = ldap::fetch(&config).await.unwrap();
    assert!(!entries.is_empty(), "the base dn should contain at least one person with an email");
    assert!(entries.iter().all(|entry| entry.email.contains('@')), "every entry keeps an address");
}
