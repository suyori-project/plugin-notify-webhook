use super::*;
use std::time::Duration;

fn set(values: &[&str]) -> impl Iterator<Item = SocketAddr> {
    values
        .iter()
        .map(|s| SocketAddr::new(s.parse().unwrap(), 0))
}

#[test]
fn rejects_special_ranges_and_mixed_answers_in_any_order() {
    let normal = ReceiverDns { private: false };
    let private = ReceiverDns { private: true };
    let blocked = [
        "0.0.0.0",
        "0.44.11.2",
        "127.88.99.127",
        "10.0.0.1",
        "172.31.0.1",
        "192.168.0.1",
        "100.64.0.1",
        "100.127.255.255",
        "169.254.169.254",
        "168.63.129.16",
        "192.0.0.9",
        "192.0.2.44",
        "192.31.196.1",
        "192.52.193.8",
        "192.88.99.1",
        "192.175.48.1",
        "198.18.2.8",
        "198.19.2.8",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.250",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:8.8.8.8",
        "::192.0.2.1",
        "64:ff9b::7f00:1",
        "64:ff9b:1::1",
        "100::1",
        "2001::1",
        "2001:1ff::1",
        "2001:db8::1",
        "2002:7f00:1::",
        "2620:4f:8000::1",
        "3fff:fff::1",
        "fd00:ec2::254",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ];
    for ip in blocked {
        assert!(normal.checked(set(&[ip])).is_err(), "{ip}");
        assert!(normal.checked(set(&["8.8.8.8", ip])).is_err(), "{ip}");
        assert!(
            normal.checked(set(&[ip, "2606:4700:4700::1111"])).is_err(),
            "{ip}"
        );
    }
    for ip in [
        "127.0.0.1",
        "169.254.169.254",
        "100.100.100.200",
        "fd00::1234",
        "::ffff:10.0.0.2",
        "8.8.8.8",
    ] {
        assert!(private.checked(set(&["10.0.0.1", ip])).is_err(), "{ip}");
    }
    let valid = ["8.8.8.8", "2606:4700:4700::1111", "2001:4860:4860::8888"];
    assert!(normal.checked(set(&valid)).unwrap().eq(set(&valid)));
    let rfc1918 = ["10.5.0.1", "172.31.255.255", "192.168.2.3"];
    assert!(private.checked(set(&rfc1918)).unwrap().eq(set(&rfc1918)));
    assert!(normal.checked(set(&[])).is_err());
    assert!(normal.checked(set(&["8.8.8.8"; 65])).is_err());
}

#[tokio::test]
async fn connector_reports_filtered_dns_as_permission_denied_without_connecting() {
    let cfg = WebhookNotifyConfig::default().with_request_timeout(Duration::from_secs(1));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!(
        "http://localhost:{}/",
        listener.local_addr().unwrap().port()
    );
    // Exercise the actual connector independently of the earlier URL guard.
    let error = http(&cfg)
        .build()
        .unwrap()
        .post(url)
        .send()
        .await
        .unwrap_err();
    assert!(denied(&error), "{error:?}");
    assert!(
        tokio::time::timeout(Duration::from_millis(25), listener.accept())
            .await
            .is_err()
    );
}

#[test]
fn typed_url_parsing_and_host_rules_reject_ambiguous_targets() {
    let cfg = WebhookNotifyConfig::default();
    for address in [
        "http://example.org",
        "ftp://example.org",
        "https://127.1",
        "https://0177.1",
        "https://2130706433",
        "https://0x7f000001",
        "https://%31%32%37.0.0.1",
        "https://[::ffff:127.0.0.1]",
        "https://localhost",
        "https://sub.localhost",
        "https://foo..bar",
        "https://example.org.",
        "https://example.org:0",
        "https://user@example.org/",
        "https://a:b@example.org/",
        "https://example.org/#foo",
    ] {
        assert!(
            cfg.validate_target_url(address, "test").is_err(),
            "{address}"
        );
    }
    let cfg = cfg.with_allowed_hosts(["*.HOOKS.example", "example.org", "[2606:4700:4700::1111]"]);
    for valid in [
        "a.hooks.example",
        "a.b.hooks.example",
        "EXAMPLE.org",
        "[2606:4700:4700::1111]",
    ] {
        assert!(
            cfg.validate_target_url(&format!("https://{valid}"), "test")
                .is_ok()
        );
    }
    for host in [
        "hooks.example",
        "ahooks.example",
        "example.org.invalid",
        "a.example.org",
        "8.8.8.8",
    ] {
        assert!(
            cfg.validate_target_url(&format!("https://{host}"), "test")
                .is_err()
        );
    }
}
