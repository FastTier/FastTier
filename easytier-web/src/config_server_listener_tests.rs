use super::get_config_server_listeners;

#[test]
fn tcp_and_udp_candidates_do_not_depend_on_default_routes() {
    for protocol in ["tcp", "udp"] {
        let listeners = get_config_server_listeners(protocol, 22020).unwrap();
        assert_eq!(listeners.len(), 2);
        assert_eq!(
            listeners[0].local_url().as_str(),
            format!("{protocol}://[::]:22020")
        );
        assert_eq!(
            listeners[1].local_url().as_str(),
            format!("{protocol}://0.0.0.0:22020")
        );
    }
}

#[test]
fn websocket_listener_remains_ipv4_only() {
    let listeners = get_config_server_listeners("ws", 22020).unwrap();
    assert_eq!(listeners.len(), 1);
    assert_eq!(listeners[0].local_url().as_str(), "ws://0.0.0.0:22020/");
}

fn urls(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn listener_urls_keep_order_scheme_and_default_port() {
    let tcp_default =
        super::parse_config_server_listener_urls(&urls(&["tcp://0.0.0.0"])).unwrap();
    assert_eq!(tcp_default, vec![("tcp", "0.0.0.0:22020".parse().unwrap())]);
    let parsed = super::parse_config_server_listener_urls(&urls(&[
        "udp://0.0.0.0:22020",
        "tcp://[::]:22021",
        "WS://127.0.0.1",
        "wss://0.0.0.0:443",
    ]))
    .unwrap();
    assert_eq!(
        parsed,
        vec![
            ("udp", "0.0.0.0:22020".parse().unwrap()),
            ("tcp", "[::]:22021".parse().unwrap()),
            ("ws", "127.0.0.1:80".parse().unwrap()),
            ("wss", "0.0.0.0:443".parse().unwrap()),
        ]
    );
}

#[test]
fn listener_urls_reject_unsupported_schemes_and_hosts() {
    for bad in [
        "quic://0.0.0.0:22020",
        "http://0.0.0.0:22020",
        "udp://example.com:22020",
        "not a url",
        "udp://",
    ] {
        assert!(
            super::parse_config_server_listener_urls(&urls(&[bad])).is_err(),
            "{bad} must be rejected"
        );
    }
}

#[test]
fn listener_plan_falls_back_to_legacy_protocol_and_port() {
    let legacy = super::config_server_listener_plan(&[], "tcp", 22020).unwrap();
    assert_eq!(legacy.len(), 2);
    assert_eq!(legacy[0].local_url().as_str(), "tcp://[::]:22020");

    let explicit = super::config_server_listener_plan(
        &urls(&["ws://0.0.0.0:22030", "udp://0.0.0.0:22031"]),
        "tcp",
        22020,
    )
    .unwrap();
    assert_eq!(explicit.len(), 2);
    assert_eq!(explicit[0].local_url().scheme(), "ws");
    assert_eq!(explicit[1].local_url().scheme(), "udp");
}

#[test]
fn join_protocol_follows_the_first_listener() {
    assert_eq!(
        super::effective_config_server_protocol(&urls(&["ws://0.0.0.0:1", "udp://0.0.0.0:2"]), "tcp"),
        "ws"
    );
    assert_eq!(super::effective_config_server_protocol(&[], "tcp"), "tcp");
}

#[tokio::test]
async fn mixed_listeners_bind_on_ephemeral_ports() {
    let plan = super::config_server_listener_plan(
        &urls(&[
            "tcp://127.0.0.1:0",
            "udp://127.0.0.1:0",
            "ws://127.0.0.1:0",
            "wss://127.0.0.1:0",
        ]),
        "udp",
        22020,
    )
    .unwrap();
    for mut listener in plan {
        let scheme = listener.local_url().scheme().to_owned();
        listener.listen().await.unwrap();
        let port = listener.local_url().port().unwrap_or(0);
        assert_ne!(port, 0, "{scheme} listener must report its real port");
    }
}

#[test]
fn invalid_protocol_is_rejected() {
    for protocol in ["invalid", "wss", "quic"] {
        assert!(get_config_server_listeners(protocol, 22020).is_err());
    }
}

#[tokio::test]
async fn ipv4_listeners_bind_even_when_ipv6_is_unavailable() {
    for protocol in ["tcp", "udp", "ws"] {
        let mut ipv4 = get_config_server_listeners(protocol, 0)
            .unwrap()
            .pop()
            .unwrap();
        // This also runs in an isolated IPv4-only network namespace without
        // default routes, so construction and binding must not probe the WAN.
        ipv4.listen().await.unwrap();
    }
}
