use r2o_controller::catalog::Catalog;
use r2o_controller::discovery::{
    DiscoveryTarget, add_measured_binding, load_exclusions, resolve_unspecified_endpoint_with,
};
use r2o_core::cidr::USER_FILE;
use r2o_core::control::SHAPE_MODERN;
use std::fs;

#[test]
fn excluded_addresses_are_never_resolved_for_discovery_or_saved() {
    // Собственный процесс теста, как у нового поколения контроллера.
    let dir = std::env::temp_dir().join(format!("r2o-exclusions-{}", std::process::id()));
    fs::create_dir_all(dir.join("lists")).unwrap();
    fs::write(dir.join("lists/ru-cidr.txt"), "203.0.113.0/24").unwrap();
    fs::write(
        dir.join(USER_FILE),
        "192.0.2.0/24 # VPN\n2001:db8::7\n#@r2o-host Example.net. # CDN",
    )
    .unwrap();
    let path = dir.join("catalog.json");
    load_exclusions(&path).unwrap();
    load_exclusions(&path).unwrap();
    fs::remove_dir_all(&dir).unwrap();

    let mut key = [0; r2o_core::control::KEY_LEN];
    key[0] = 4;
    key[1..5].copy_from_slice(&[192, 0, 2, 1]);
    key[17..21].copy_from_slice(&[198, 51, 100, 1]);
    key[33..35].copy_from_slice(&40000_u16.to_be_bytes());
    key[35..37].copy_from_slice(&443_u16.to_be_bytes());
    key[37] = 6;
    let hello = r2o_core::control::HelloEvent {
        key,
        host: Some(b"media.example.net".to_vec()),
        shape: Some(SHAPE_MODERN),
        r2o_wire_len: Some(512),
        quic_snapshot: None,
        tcp_has_timestamp: Some(true),
        tcp_client_is_low: Some(true),
    };
    assert!(DiscoveryTarget::syn_hint(&hello).unwrap().is_excluded());
    assert!(DiscoveryTarget::from_event(&hello).is_none());
    assert!(DiscoveryTarget::from_legacy_suspect(&hello, SHAPE_MODERN).is_none());

    let mut quic_catalog = Catalog::default();
    for (host, server) in [
        ("media.example.net", "198.51.100.1:443"),
        ("cdn.example.org", "192.0.2.9:443"),
        ("site.ru", "[2001:db8::8]:443"),
    ] {
        assert!(
            r2o_controller::discovery::add_confirmed_quic_name_binding(
                &mut quic_catalog,
                host,
                server.parse().unwrap(),
                "",
                "r2o-plan 1 10\nid 00000000000000000000000000000000\nproto udp quic\nquicsplit 1\n",
                125
            )
            .is_err()
        );
    }
    assert!(quic_catalog.boxes.is_empty());

    let plan =
        "r2o-plan 1 11\nid 00000000000000000000000000000000\nproto tcp tls\nsplit sni_middle +0\n";
    for (family, wildcard, excluded, allowed) in [
        (4, "0.0.0.0:443", "192.0.2.7", "198.51.100.1"),
        (6, "[::]:443", "2001:db8::7", "2001:db8::8"),
    ] {
        let endpoint = |ip: &str| std::net::SocketAddr::new(ip.parse().unwrap(), 443).to_string();
        let mut target = DiscoveryTarget {
            host: "shared.example.org".into(),
            endpoint: endpoint(excluded),
            family,
            shape: SHAPE_MODERN,
            tcp_profile: 0,
        };
        let mut catalog = Catalog::default();
        for host in [
            "example.net",
            "A.B.Example.NET.",
            "site.ru",
            "cdn.xn--p1ai",
            "maps.yandex.net",
        ] {
            let blocked = DiscoveryTarget {
                host: host.to_string(),
                endpoint: endpoint(allowed),
                ..target.clone()
            };
            assert!(blocked.is_excluded());
            assert!(add_measured_binding(&mut catalog, &blocked, plan, 123).is_err());
            assert!(
                resolve_unspecified_endpoint_with(
                    &DiscoveryTarget {
                        endpoint: wildcard.into(),
                        ..blocked
                    },
                    |_, _, _| unreachable!()
                )
                .is_err()
            );
        }
        assert!(r2o_controller::discovery::excluded(
            "203.0.113.17".parse().unwrap()
        ));
        assert!(resolve_unspecified_endpoint_with(&target, |_, _, _| unreachable!()).is_err());
        assert!(add_measured_binding(&mut catalog, &target, plan, 123).is_err());
        assert!(catalog.boxes.is_empty());
        target.endpoint = wildcard.into();
        let resolved = resolve_unspecified_endpoint_with(&target, |_, _, _| {
            Ok(vec![excluded.parse().unwrap(), allowed.parse().unwrap()])
        })
        .unwrap();
        assert_eq!(resolved.endpoint, endpoint(allowed));
        add_measured_binding(&mut catalog, &resolved, plan, 124).unwrap();
        assert_eq!(catalog.boxes[0].bindings[0].endpoint, resolved.endpoint);
    }
}
