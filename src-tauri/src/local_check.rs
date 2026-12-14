use chrono::Utc;
use reqwest::Client;
use serde_json::{json, Value};
use std::{
    net::{IpAddr, SocketAddr},
    time::Duration,
};

mod public_dns;
pub(crate) mod target;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum DnsMode {
    System,
    Public,
    /// Public DNS that answers as a resolver inside mainland China does. Only
    /// target checks use it; requests from the interface never select it.
    Mainland,
}

impl DnsMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Public => "public",
            Self::Mainland => "mainland",
        }
    }
}

fn public_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, c, _] = v.octets();
            !(a == 0
                || a == 10
                || a == 127
                || a >= 224
                || (a == 100 && (64..=127).contains(&b))
                || (a == 169 && b == 254)
                || (a == 172 && (16..=31).contains(&b))
                || (a == 192 && (b == 0 || b == 168))
                || (a == 198 && (b == 18 || b == 19 || (b == 51 && c == 100)))
                || (a == 203 && b == 0 && c == 113))
        }
        IpAddr::V6(v) => {
            if let Some(mapped) = v.to_ipv4_mapped() {
                return public_ip(IpAddr::V4(mapped));
            }
            let s = v.segments();
            // Keep the existing global-unicast-only policy. In particular,
            // NAT64, IPv4-compatible, ULA, link-local and multicast addresses
            // must not bypass the IPv4/private-address checks through IPv6.
            if (s[0] & 0xe000) != 0x2000 {
                return false;
            }
            // IANA special-purpose registry, including its more-specific
            // globally reachable exceptions within 2001::/23:
            // https://www.iana.org/assignments/iana-ipv6-special-registry/
            if s[0] == 0x2001 && s[1] < 0x0200 {
                return (s[1] == 1
                    && s[2..7].iter().all(|segment| *segment == 0)
                    && (1..=3).contains(&s[7]))
                    || s[1] == 3
                    || (s[1] == 4 && s[2] == 0x112)
                    || (s[1] & 0xfff0) == 0x20
                    || (s[1] & 0xfff0) == 0x30;
            }
            // Documentation prefixes and 6to4 are not accepted as ordinary
            // public website destinations. Teredo is excluded above.
            !(s[0] == 0x2002
                || (s[0] == 0x2001 && s[1] == 0xdb8)
                || (s[0] == 0x3fff && (s[1] & 0xf000) == 0))
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum CheckIssue {
    InvalidUrl,
    DnsTimeout,
    DnsFailed,
    DnsEmpty,
    PublicDnsTimeout,
    PublicDnsFailed,
    PublicDnsInvalidResponse,
    PublicDnsResponseTooLarge,
    /// Public DNS answered that the name does not exist (NXDOMAIN).
    PublicDnsNoSuchDomain,
    VirtualAddress,
    NonPublicAddress,
    ClientInitialization,
}

impl CheckIssue {
    pub(crate) fn details(&self) -> (&'static str, &'static str, &'static str) {
        match self {
            Self::InvalidUrl => ("invalid_url", "address", "地址格式不支持，只能检查公开的 HTTPS 网站"),
            Self::DnsTimeout => ("dns_timeout", "dns", "查询网站地址超时，请稍后重试"),
            Self::DnsFailed => ("dns_failed", "dns", "当前电脑无法解析网站域名，请检查网络后重试"),
            Self::DnsEmpty => ("dns_no_answer", "dns", "没有查询到网站的 IP 地址，尚未连接网站"),
            Self::PublicDnsTimeout => ("public_dns_timeout", "dns", "公共 DNS 查询超时，尚未连接网站，请稍后重试"),
            Self::PublicDnsFailed => ("public_dns_failed", "dns", "未能从公共 DNS 查询网站地址，尚未连接网站，请稍后重试"),
            Self::PublicDnsInvalidResponse => ("public_dns_invalid_response", "dns", "公共 DNS 返回的信息不完整或不匹配，已停止检测，尚未连接网站"),
            Self::PublicDnsResponseTooLarge => ("public_dns_response_too_large", "dns", "公共 DNS 返回的信息超出检查范围，已停止检测，尚未连接网站"),
            Self::PublicDnsNoSuchDomain => ("public_dns_no_such_domain", "dns", "公共 DNS 查不到这个域名（域名不存在或解析已撤掉），尚未连接网站"),
            Self::VirtualAddress => ("virtual_dns_address", "dns", "本机网络设置影响了检测：域名返回虚拟地址范围，可能与代理或 VPN 有关。尚未连接网站，不能据此判断网站是否可用"),
            Self::NonPublicAddress => ("blocked_non_public_address", "dns", "域名指向非公开地址，已停止检测。尚未连接网站，请检查域名和本机网络设置"),
            Self::ClientInitialization => ("client_initialization", "connection", "无法启动网站检查，请稍后重试"),
        }
    }
}

fn virtual_address(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v) => {
            let [a, b, _, _] = v.octets();
            a == 198 && (b == 18 || b == 19)
        }
        // Proxy and VPN tools hand out IPv6 fake addresses from fc00::/18.
        // The rest of fc00::/7 stays an ordinary non-public address.
        IpAddr::V6(v) => {
            let s = v.segments();
            (s[0] == 0xfc00 && (s[1] & 0xc000) == 0)
                || v.to_ipv4_mapped()
                    .is_some_and(|v| virtual_address(IpAddr::V4(v)))
        }
    }
}

// Keep mixed public/private answers blocked. A more useful diagnosis must not
// weaken the address check or allow a virtual DNS response to reach transport.
fn validate_addresses(addrs: &[SocketAddr]) -> Result<(), CheckIssue> {
    if addrs.is_empty() {
        return Err(CheckIssue::DnsEmpty);
    }
    if addrs
        .iter()
        .any(|a| !public_ip(a.ip()) && !virtual_address(a.ip()))
    {
        return Err(CheckIssue::NonPublicAddress);
    }
    if addrs.iter().any(|a| virtual_address(a.ip())) {
        return Err(CheckIssue::VirtualAddress);
    }
    Ok(())
}

pub(crate) async fn client_for_probe(
    url: &url::Url,
    mode: DnsMode,
    timeout: Duration,
) -> Result<Client, CheckIssue> {
    client_for_with_timeout(url, mode, timeout).await
}

async fn client_for_with_timeout(
    url: &url::Url,
    mode: DnsMode,
    timeout: Duration,
) -> Result<Client, CheckIssue> {
    if url.scheme() != "https"
        || url.host_str().is_none()
        || !url.username().is_empty()
        || url.password().is_some()
    {
        return Err(CheckIssue::InvalidUrl);
    }
    let host = url
        .host_str()
        .unwrap()
        .trim_start_matches('[')
        .trim_end_matches(']');
    let port = url.port_or_known_default().ok_or(CheckIssue::InvalidUrl)?;
    let addrs: Vec<SocketAddr> = if let Ok(ip) = host.parse::<IpAddr>() {
        vec![SocketAddr::new(ip, port)]
    } else if mode == DnsMode::Public {
        public_dns::resolve(host, port).await?
    } else if mode == DnsMode::Mainland {
        public_dns::resolve_mainland(host, port).await?
    } else {
        tokio::time::timeout(
            Duration::from_secs(3),
            tokio::net::lookup_host((host, port)),
        )
        .await
        .map_err(|_| CheckIssue::DnsTimeout)?
        .map_err(|_| CheckIssue::DnsFailed)?
        .collect()
    };
    validate_addresses(&addrs)?;
    Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .https_only(true)
        .timeout(timeout)
        .resolve_to_addrs(host, &addrs)
        .build()
        .map_err(|_| CheckIssue::ClientInitialization)
}

#[cfg(test)]
pub async fn check(label: &str, initial: &str) -> Value {
    check_with_mode(label, initial, DnsMode::System).await
}

#[cfg(test)]
pub async fn check_with_mode(label: &str, initial: &str, mode: DnsMode) -> Value {
    check_target(label, initial, mode, false).await
}

/// The manual check of one target. With `mainland_first` (大陆访问地址), the
/// host is first resolved the way a resolver in mainland China answers; when
/// that resolver cannot be used, the check runs again in `mode`.
pub async fn check_target(
    label: &str,
    initial: &str,
    mode: DnsMode,
    mainland_first: bool,
) -> Value {
    check_inner(&target::Network, label, initial, mode, mainland_first).await
}

async fn check_inner(
    net: &dyn target::Connect,
    label: &str,
    initial: &str,
    mode: DnsMode,
    mainland_first: bool,
) -> Value {
    let checked_at = Utc::now().to_rfc3339();
    let probe = target::probe(
        net,
        initial,
        mainland_first,
        target::Resolution::Fixed(mode),
    )
    .await;
    let (status, stage, message) = target::manual_outcome(&probe.kind);
    let mut value = result(
        label,
        status,
        target::reason(&probe.kind),
        stage,
        message,
        &checked_at,
        &probe.url,
    );
    value["dnsMode"] = json!(probe.mode.as_str());
    value
}

fn result(
    label: &str,
    status: &str,
    reason: &str,
    stage: &str,
    message: &str,
    checked_at: &str,
    url: &str,
) -> Value {
    json!({"label":label,"status":status,"reason":reason,"stage":stage,"message":message,
        "checkedAt":checked_at,"source":"local","url":url})
}

pub fn timeout_result(label: &str, url: &str) -> Value {
    let mut value = result(
        label,
        "unknown",
        "request_timeout",
        "connection",
        "本机检查超时，请稍后重试",
        &Utc::now().to_rfc3339(),
        url,
    );
    value["dnsMode"] = json!(DnsMode::System.as_str());
    value
}

pub fn timeout_result_with_mode(label: &str, url: &str, mode: DnsMode) -> Value {
    let mut value = timeout_result(label, url);
    value["dnsMode"] = json!(mode.as_str());
    value
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_local_and_special_ips() {
        for ip in [
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "198.18.0.1",
            "198.19.255.254",
            "::1",
            "fc00::1",
            "::ffff:127.0.0.1",
            "::ffff:198.18.0.1",
        ] {
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
        }
        assert!(public_ip("1.1.1.1".parse().unwrap()));
    }

    #[test]
    fn diagnosis_distinguishes_empty_virtual_and_mixed_dns_without_allowing_any() {
        let addr = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 443);
        assert_eq!(validate_addresses(&[]), Err(CheckIssue::DnsEmpty));
        assert_eq!(
            validate_addresses(&[addr("198.18.0.1")]),
            Err(CheckIssue::VirtualAddress)
        );
        assert_eq!(
            validate_addresses(&[addr("1.1.1.1"), addr("198.18.0.1")]),
            Err(CheckIssue::VirtualAddress)
        );
        assert_eq!(
            validate_addresses(&[addr("1.1.1.1"), addr("127.0.0.1")]),
            Err(CheckIssue::NonPublicAddress)
        );
        assert_eq!(
            validate_addresses(&[addr("198.18.0.1"), addr("10.0.0.1")]),
            Err(CheckIssue::NonPublicAddress)
        );
        assert_eq!(validate_addresses(&[addr("1.1.1.1")]), Ok(()));
    }

    #[test]
    fn ipv6_special_prefixes_and_translation_cannot_bypass_address_guards() {
        for ip in [
            "2001::1",                           // Teredo
            "2001:2::1",                         // Benchmarking
            "2001:2:0:ffff:ffff:ffff:ffff:ffff", // End of benchmarking /48
            "2001:10::1",                        // Deprecated ORCHID /28
            "2001:1f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:1::4",     // Outside globally reachable anycast exceptions
            "2001:4:113::1", // Outside AS112 exception
            "2001:1ff:ffff:ffff:ffff:ffff:ffff:ffff", // End of IETF /23
            "2001:db8::1",
            "2002::1",
            "2002:7f00:1::1", // 6to4 embedding loopback
            "2002:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
            "3fff::1",
            "3fff:fff:ffff:ffff:ffff:ffff:ffff:ffff", // End of documentation /20
            "64:ff9b::7f00:1",                        // Well-known NAT64 embedding loopback
            "64:ff9b::101:101",                       // NAT64 remains conservatively blocked
            "64:ff9b:1::a00:1",                       // Local-use NAT64
            "::127.0.0.1",                            // Deprecated IPv4-compatible
            "::ffff:10.0.0.1",
            "::ffff:198.18.0.1",
            "100::1",
            "100:0:0:1::1",
            "5f00::1",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            assert!(!public_ip(ip), "{ip}");
            assert!(
                validate_addresses(&[
                    SocketAddr::new("1.1.1.1".parse().unwrap(), 443),
                    SocketAddr::new(ip, 443),
                ])
                .is_err(),
                "mixed answer containing {ip}"
            );
        }
        // Preserve ordinary public IPv6 and IANA's globally reachable
        // exceptions rather than rejecting their containing block wholesale.
        for ip in [
            "2606:4700:4700::1111",
            "2001:4860:4860::8888",
            "2001:1::1",
            "2001:1::2",
            "2001:1::3",
            "2001:3::1",
            "2001:4:112::1",
            "2001:20::1",
            "2001:2f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:30::1",
            "2001:3f:ffff:ffff:ffff:ffff:ffff:ffff",
            "2001:200::1", // Just beyond IETF /23
            "2620:4f:8000::1",
            "3fff:1000::1", // Just beyond documentation /20
            "::ffff:1.1.1.1",
        ] {
            assert!(public_ip(ip.parse().unwrap()), "{ip}");
        }
    }

    #[test]
    fn proxy_ipv6_fake_range_is_virtual_and_other_unique_local_addresses_are_not() {
        let addr = |ip: &str| SocketAddr::new(ip.parse().unwrap(), 443);
        for ip in [
            "fc00::1",
            "fc00::",
            "fc00:3fff:ffff:ffff:ffff:ffff:ffff:ffff",
            "fc00:1234::5",
        ] {
            assert!(virtual_address(ip.parse().unwrap()), "{ip}");
            assert!(!public_ip(ip.parse().unwrap()), "{ip}");
            assert_eq!(
                validate_addresses(&[addr(ip)]),
                Err(CheckIssue::VirtualAddress),
                "{ip}"
            );
        }
        for ip in [
            "fc00:4000::1",
            "fc01::1",
            "fd00::1",
            "fdff::1",
            "fbff::1",
            "fe80::1",
        ] {
            assert!(!virtual_address(ip.parse().unwrap()), "{ip}");
            assert_eq!(
                validate_addresses(&[addr(ip)]),
                Err(CheckIssue::NonPublicAddress),
                "{ip}"
            );
        }
        // A fake address mixed with a private one is still blocked as private.
        assert_eq!(
            validate_addresses(&[addr("fc00::1"), addr("fd00::1")]),
            Err(CheckIssue::NonPublicAddress)
        );
    }

    #[tokio::test]
    async fn manual_check_fails_a_missing_domain_only_in_public_resolution() {
        use target::testing::FakeNet;
        let net = FakeNet::new("http://127.0.0.1:9");
        net.fail(
            "gone.example",
            DnsMode::Public,
            CheckIssue::PublicDnsNoSuchDomain,
        );
        net.fail("empty.example", DnsMode::Public, CheckIssue::DnsEmpty);
        net.fail("empty.example", DnsMode::System, CheckIssue::DnsEmpty);
        for host in ["gone.example", "empty.example"] {
            let value = check_inner(
                &net,
                "目标网站",
                &format!("https://{host}/a?code=Code1"),
                DnsMode::Public,
                false,
            )
            .await;
            assert_eq!(value["status"], "failed", "{host}");
            assert_eq!(value["reason"], "dns_unresolvable");
            assert_eq!(value["stage"], "dns");
            assert_eq!(value["dnsMode"], "public");
            assert!(value["message"].as_str().unwrap().contains("访客打不开"));
        }
        // An empty system answer can be a local setting: still unknown.
        let value = check_inner(
            &net,
            "目标网站",
            "https://empty.example/",
            DnsMode::System,
            false,
        )
        .await;
        assert_eq!(value["status"], "unknown");
        assert_eq!(value["reason"], "dns_no_answer");
    }

    #[tokio::test]
    async fn manual_check_of_a_mainland_address_asks_the_mainland_resolver_first() {
        use target::testing::FakeNet;
        let net = FakeNet::new("http://127.0.0.1:9");
        net.fail(
            "mirror.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsNoSuchDomain,
        );
        let value = check_inner(
            &net,
            "大陆访问地址 1",
            "https://mirror.example/",
            DnsMode::System,
            true,
        )
        .await;
        assert_eq!(value["status"], "failed");
        assert_eq!(value["dnsMode"], "mainland");
        assert_eq!(
            net.calls(),
            [("mirror.example".to_string(), DnsMode::Mainland)]
        );
        // The mainland resolver is unreachable: the mode the user asked for.
        let net = FakeNet::new("http://127.0.0.1:9");
        net.fail(
            "mirror.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsFailed,
        );
        net.fail(
            "mirror.example",
            DnsMode::System,
            CheckIssue::VirtualAddress,
        );
        let value = check_inner(
            &net,
            "大陆访问地址 1",
            "https://mirror.example/",
            DnsMode::System,
            true,
        )
        .await;
        assert_eq!(value["status"], "unknown");
        assert_eq!(value["reason"], "virtual_dns_address");
        assert_eq!(value["dnsMode"], "system");
        // Official addresses keep the requested mode only.
        let net = FakeNet::new("http://127.0.0.1:9");
        net.fail(
            "www.example.org",
            DnsMode::Public,
            CheckIssue::PublicDnsTimeout,
        );
        let value = check_inner(
            &net,
            "官网链接",
            "https://www.example.org/",
            DnsMode::Public,
            false,
        )
        .await;
        assert_eq!(value["reason"], "public_dns_timeout");
        assert_eq!(
            net.calls(),
            [("www.example.org".to_string(), DnsMode::Public)]
        );
    }

    #[tokio::test]
    async fn blocked_destinations_return_specific_unknown_before_transport() {
        for (url, reason) in [
            ("https://198.18.0.1/", "virtual_dns_address"),
            ("https://127.0.0.1/", "blocked_non_public_address"),
            ("https://[::1]/", "blocked_non_public_address"),
            ("https://[::ffff:198.18.0.1]/", "virtual_dns_address"),
            ("http://127.0.0.1/", "invalid_url"),
            ("https://user:password@example.com/", "invalid_url"),
        ] {
            let value = check("目标网站", url).await;
            assert_eq!(value["status"], "unknown", "{url}");
            assert_eq!(value["reason"], reason, "{url}");
            assert_eq!(value["source"], "local");
            assert!(!value["message"]
                .as_str()
                .unwrap()
                .contains("不经过系统代理"));
        }
    }

    #[tokio::test]
    async fn public_mode_does_not_resolve_or_connect_to_literal_or_local_destinations() {
        for (url, reason) in [
            ("https://198.18.0.1/", "virtual_dns_address"),
            ("https://[::ffff:198.18.0.1]/", "virtual_dns_address"),
            ("https://127.0.0.1/", "blocked_non_public_address"),
            ("https://[::1]/", "blocked_non_public_address"),
            ("https://localhost/", "blocked_non_public_address"),
            ("https://test.localhost/", "blocked_non_public_address"),
            ("https://router.local/", "blocked_non_public_address"),
            ("https://router.home.arpa/", "blocked_non_public_address"),
            ("http://example.org/", "invalid_url"),
            ("https://user:password@example.org/", "invalid_url"),
        ] {
            let result = check_with_mode("目标网站", url, DnsMode::Public).await;
            assert_eq!(result["status"], "unknown", "{url}");
            assert_eq!(result["reason"], reason, "{url}");
            assert_eq!(result["dnsMode"], "public");
            assert_eq!(result["source"], "local");
        }
        assert_eq!(
            timeout_result_with_mode("目标网站", "https://example.org/", DnsMode::Public)
                ["dnsMode"],
            "public"
        );
        assert_eq!(
            timeout_result("目标网站", "https://example.org/")["dnsMode"],
            "system"
        );
    }

    #[tokio::test]
    async fn probe_client_reuses_the_same_address_and_https_guards() {
        for mode in [DnsMode::System, DnsMode::Public] {
            for (address, expected) in [
                ("https://198.18.0.1/", "虚拟地址"),
                ("https://127.0.0.1/", "非公开地址"),
                ("https://[::1]/", "非公开地址"),
                ("https://[2002:7f00:1::1]/", "非公开地址"),
                ("https://[2001:2::1]/", "非公开地址"),
                ("https://[3fff::1]/", "非公开地址"),
                ("https://[64:ff9b::7f00:1]/", "非公开地址"),
                ("http://example.org/", "HTTPS"),
                ("https://user:password@example.org/", "HTTPS"),
            ] {
                let url = url::Url::parse(address).unwrap();
                let error = client_for_probe(&url, mode, Duration::from_secs(30))
                    .await
                    .unwrap_err();
                assert!(error.details().2.contains(expected), "{address}: {error:?}");
            }
        }
    }

    #[test]
    fn probe_reason_survives_to_domain_checks_without_classifying_text() {
        for (addresses, reason) in [
            (vec!["198.18.0.1:443"], "virtual_dns_address"),
            (
                vec!["198.18.0.1:443", "10.0.0.1:443"],
                "blocked_non_public_address",
            ),
            (
                vec!["1.1.1.1:443", "127.0.0.1:443"],
                "blocked_non_public_address",
            ),
            (vec![], "dns_no_answer"),
        ] {
            let addresses = addresses
                .iter()
                .map(|value| value.parse().unwrap())
                .collect::<Vec<_>>();
            let issue = validate_addresses(&addresses).unwrap_err();
            let (check, risk) = crate::domain_check::classify_probe_detailed(
                "路径",
                "https://example.com/r/",
                None,
                Err(issue.into()),
            );
            let serialized = serde_json::to_value(check).unwrap();
            assert_eq!(serialized["reason"], reason);
            assert_eq!(serialized["level"], "error");
            assert_eq!(risk, crate::domain_check::ProbeRisk::Unreachable);
        }
        let (check, _) = crate::domain_check::classify_probe_detailed(
            "路径",
            "https://example.com/r/",
            None,
            Err(crate::cloud::ProbeError {
                message: "virtual_dns_address VPN 虚拟地址".into(),
                reason: None,
            }),
        );
        assert!(serde_json::to_value(check).unwrap().get("reason").is_none());
    }
}
