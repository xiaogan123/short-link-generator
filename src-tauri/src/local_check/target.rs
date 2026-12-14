//! One check of a target address (where a short link sends visitors).
//! Shared by the manual 检测 and the automatic patrol, so both judge a target
//! the same way. Anonymous: no credentials, no Cloud access.
use super::{client_for_with_timeout, CheckIssue, DnsMode};
use futures_util::future::BoxFuture;
use reqwest::{Client, Method, StatusCode};
use std::time::Duration;

/// Timeout of one HTTP request (each hop, and the GET that confirms a HEAD).
pub(crate) const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
const MAX_HOPS: usize = 3;

/// Resolves a URL's host and returns a client pinned to the validated
/// addresses, plus the URL to send with it. Production uses [`Network`]; tests
/// substitute a local server without loosening the production guards.
pub(crate) trait Connect: Send + Sync {
    fn connect<'a>(
        &'a self,
        url: &'a url::Url,
        mode: DnsMode,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(Client, url::Url), CheckIssue>>;
}

pub(crate) struct Network;

impl Connect for Network {
    fn connect<'a>(
        &'a self,
        url: &'a url::Url,
        mode: DnsMode,
        timeout: Duration,
    ) -> BoxFuture<'a, Result<(Client, url::Url), CheckIssue>> {
        Box::pin(async move {
            client_for_with_timeout(url, mode, timeout)
                .await
                .map(|client| (client, url.clone()))
        })
    }
}

/// How hosts are resolved along the way.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Resolution {
    /// Always this mode (the manual check: the mode the user's check uses).
    Fixed(DnsMode),
    /// System DNS; a virtual (proxy) address switches to public DNS for the
    /// rest of the check, and a system lookup failure is confirmed there.
    Auto,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) enum ProbeKind {
    /// 2xx, directly or after following redirects.
    Success,
    /// 404/410 (a HEAD answer was confirmed with GET).
    Missing,
    /// 5xx (a HEAD answer was confirmed with GET).
    ServerError,
    /// Public DNS: the target's own domain does not exist or has no address.
    Unresolvable,
    /// The same, but for an address the target redirected to.
    RedirectUnresolvable,
    Issue(CheckIssue),
    Restricted,
    Challenge,
    RedirectLimit,
    RedirectMissing,
    RedirectInvalid,
    Inconclusive,
    Timeout,
    Transport,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct Probe {
    pub kind: ProbeKind,
    /// The resolution actually used for the last step.
    pub mode: DnsMode,
    /// The last address requested.
    pub url: String,
}

/// Plain-language message for a target whose domain no longer resolves.
pub(crate) const UNRESOLVABLE_MESSAGE: &str =
    "这个域名已经解析不出来了（域名不存在或解析已撤掉），访客打不开";

fn definite_unresolvable(issue: &CheckIssue, mode: DnsMode) -> bool {
    // Only public resolvers can say "does not exist"; an empty system answer
    // may be a local network setting.
    mode != DnsMode::System
        && matches!(
            issue,
            CheckIssue::PublicDnsNoSuchDomain | CheckIssue::DnsEmpty
        )
}

/// The mainland resolver gave no usable answer: try the ordinary way instead.
fn mainland_inconclusive(issue: &CheckIssue) -> bool {
    matches!(
        issue,
        CheckIssue::PublicDnsTimeout
            | CheckIssue::PublicDnsFailed
            | CheckIssue::PublicDnsInvalidResponse
            | CheckIssue::PublicDnsResponseTooLarge
            | CheckIssue::ClientInitialization
    )
}

fn start_mode(resolution: Resolution) -> DnsMode {
    match resolution {
        Resolution::Fixed(mode) => mode,
        Resolution::Auto => DnsMode::System,
    }
}

/// Checks one target. With `mainland_first`, hosts are first resolved the way
/// a resolver in mainland China answers; only when that resolver cannot be
/// used is the check repeated with `resolution`.
pub(crate) async fn probe(
    net: &dyn Connect,
    initial: &str,
    mainland_first: bool,
    resolution: Resolution,
) -> Probe {
    let url = match url::Url::parse(initial) {
        Ok(url) => url,
        Err(_) => {
            return Probe {
                kind: ProbeKind::Issue(CheckIssue::InvalidUrl),
                mode: if mainland_first {
                    DnsMode::Mainland
                } else {
                    start_mode(resolution)
                },
                url: initial.into(),
            }
        }
    };
    if mainland_first {
        let found = follow(net, url.clone(), Resolution::Fixed(DnsMode::Mainland)).await;
        match &found.kind {
            ProbeKind::Issue(issue) if mainland_inconclusive(issue) => {}
            _ => return found,
        }
    }
    follow(net, url, resolution).await
}

async fn connect(
    net: &dyn Connect,
    url: &url::Url,
    mode: &mut DnsMode,
    resolution: Resolution,
    hop: usize,
) -> Result<(Client, url::Url), ProbeKind> {
    let issue = match net.connect(url, *mode, REQUEST_TIMEOUT).await {
        Ok(found) => return Ok(found),
        Err(issue) => issue,
    };
    let issue = match (resolution, *mode, issue) {
        (Resolution::Auto, DnsMode::System, CheckIssue::VirtualAddress) => {
            *mode = DnsMode::Public;
            match net.connect(url, *mode, REQUEST_TIMEOUT).await {
                Ok(found) => return Ok(found),
                Err(issue) => issue,
            }
        }
        (
            Resolution::Auto,
            DnsMode::System,
            issue @ (CheckIssue::DnsFailed | CheckIssue::DnsEmpty),
        ) => {
            // Confirm with public DNS. Only its "does not exist" counts; a
            // name it can resolve stays a local lookup problem.
            match net.connect(url, DnsMode::Public, REQUEST_TIMEOUT).await {
                Err(public) if definite_unresolvable(&public, DnsMode::Public) => {
                    *mode = DnsMode::Public;
                    public
                }
                _ => issue,
            }
        }
        (_, _, issue) => issue,
    };
    Err(if definite_unresolvable(&issue, *mode) {
        if hop == 0 {
            ProbeKind::Unresolvable
        } else {
            ProbeKind::RedirectUnresolvable
        }
    } else {
        ProbeKind::Issue(issue)
    })
}

/// A HEAD answer that would count against the site is asked again with GET:
/// some sites answer HEAD wrongly. 405 means HEAD is not supported at all.
fn confirm_with_get(status: StatusCode) -> bool {
    status == StatusCode::METHOD_NOT_ALLOWED
        || status == StatusCode::NOT_FOUND
        || status == StatusCode::GONE
        || status.is_server_error()
}

async fn follow(net: &dyn Connect, mut url: url::Url, resolution: Resolution) -> Probe {
    let mut mode = start_mode(resolution);
    let done = |kind: ProbeKind, mode: DnsMode, url: &url::Url| Probe {
        kind,
        mode,
        url: url.to_string(),
    };
    for hop in 0..=MAX_HOPS {
        let (client, request_url) = match connect(net, &url, &mut mode, resolution, hop).await {
            Ok(found) => found,
            Err(kind) => return done(kind, mode, &url),
        };
        // Redirects are disabled on the client; each hop is resolved and
        // validated again above. Only status and headers are read: the body
        // of a GET is never downloaded.
        let mut response = client
            .request(Method::HEAD, request_url.clone())
            .send()
            .await;
        if response
            .as_ref()
            .is_ok_and(|response| confirm_with_get(response.status()))
        {
            response = client.request(Method::GET, request_url).send().await;
        }
        let response = match response {
            Ok(response) => response,
            Err(error) => {
                let kind = if error.is_timeout() {
                    ProbeKind::Timeout
                } else {
                    ProbeKind::Transport
                };
                return done(kind, mode, &url);
            }
        };
        if response
            .headers()
            .get("cf-mitigated")
            .and_then(|v| v.to_str().ok())
            == Some("challenge")
        {
            return done(ProbeKind::Challenge, mode, &url);
        }
        let status = response.status();
        if status.is_redirection() {
            if hop == MAX_HOPS {
                return done(ProbeKind::RedirectLimit, mode, &url);
            }
            let Some(location) = response
                .headers()
                .get(reqwest::header::LOCATION)
                .and_then(|v| v.to_str().ok())
            else {
                return done(ProbeKind::RedirectMissing, mode, &url);
            };
            url = match url.join(location) {
                Ok(next) => next,
                Err(_) => return done(ProbeKind::RedirectInvalid, mode, &url),
            };
            continue;
        }
        let kind = if status.is_success() {
            ProbeKind::Success
        } else if status == StatusCode::FORBIDDEN
            || status == StatusCode::TOO_MANY_REQUESTS
            || status == StatusCode::UNAUTHORIZED
        {
            ProbeKind::Restricted
        } else if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
            ProbeKind::Missing
        } else if status.is_server_error() {
            ProbeKind::ServerError
        } else {
            ProbeKind::Inconclusive
        };
        return done(kind, mode, &url);
    }
    done(ProbeKind::Inconclusive, mode, &url)
}

/// Stable reason code of a probe result.
pub(crate) fn reason(kind: &ProbeKind) -> &'static str {
    match kind {
        ProbeKind::Success => "http_success",
        ProbeKind::Missing => "http_missing",
        ProbeKind::ServerError => "http_server_error",
        ProbeKind::Unresolvable => "dns_unresolvable",
        ProbeKind::RedirectUnresolvable => "redirect_unresolvable",
        ProbeKind::Issue(issue) => issue.details().0,
        ProbeKind::Restricted => "http_restricted",
        ProbeKind::Challenge => "http_challenge",
        ProbeKind::RedirectLimit => "redirect_limit",
        ProbeKind::RedirectMissing => "redirect_missing",
        ProbeKind::RedirectInvalid => "redirect_invalid",
        ProbeKind::Inconclusive => "http_inconclusive",
        ProbeKind::Timeout => "request_timeout",
        ProbeKind::Transport => "transport_error",
    }
}

/// Status, stage and message shown by the manual 检测.
pub(crate) fn manual_outcome(kind: &ProbeKind) -> (&'static str, &'static str, &'static str) {
    match kind {
        ProbeKind::Success => ("passed", "response", "当前电脑已收到网站的正常响应"),
        ProbeKind::Missing => ("failed", "response", "页面不存在或已移除（404/410）"),
        ProbeKind::ServerError => ("failed", "response", "网站服务器报错"),
        ProbeKind::Unresolvable => ("failed", "dns", UNRESOLVABLE_MESSAGE),
        ProbeKind::RedirectUnresolvable => (
            "unknown",
            "redirect",
            "网站跳转到的下一个地址解析不出来，尚不能确认最终页面",
        ),
        ProbeKind::Issue(issue) => {
            let (_, stage, message) = issue.details();
            ("unknown", stage, message)
        }
        ProbeKind::Restricted => (
            "unknown",
            "response",
            "网站限制了自动检查，请在浏览器中确认",
        ),
        ProbeKind::Challenge => (
            "unknown",
            "response",
            "网站要求验证码，自动检查无法确认，请在浏览器中查看",
        ),
        ProbeKind::RedirectLimit => (
            "unknown",
            "redirect",
            "网站连续跳转次数过多，尚不能确认最终页面",
        ),
        ProbeKind::RedirectMissing => ("unknown", "redirect", "网站要求跳转，但没有提供新地址"),
        ProbeKind::RedirectInvalid => ("unknown", "redirect", "网站提供的跳转地址无效"),
        ProbeKind::Inconclusive => (
            "unknown",
            "response",
            "已收到网站响应，但尚不能确认页面可用",
        ),
        ProbeKind::Timeout => ("unknown", "connection", "连接网站超时，尚不能确认是否可用"),
        ProbeKind::Transport => (
            "unknown",
            "connection",
            "当前电脑未能连接网站，可能与网络、证书或连接限制有关",
        ),
    }
}

#[cfg(test)]
pub(crate) mod testing {
    //! A local stand-in for DNS and HTTPS: every host is served by one local
    //! mock server under `/<host><path>`, and DNS answers can be scripted per
    //! host and mode. Requests still go through the real HTTP stack.
    use super::*;
    use std::{collections::HashMap, sync::Mutex};

    #[derive(Default)]
    pub(crate) struct FakeNet {
        pub base: String,
        pub dns: Mutex<HashMap<(String, DnsMode), CheckIssue>>,
        pub calls: Mutex<Vec<(String, DnsMode)>>,
    }

    impl FakeNet {
        pub(crate) fn new(base: &str) -> Self {
            Self {
                base: base.trim_end_matches('/').into(),
                ..Self::default()
            }
        }
        pub(crate) fn fail(&self, host: &str, mode: DnsMode, issue: CheckIssue) {
            self.dns.lock().unwrap().insert((host.into(), mode), issue);
        }
        pub(crate) fn calls(&self) -> Vec<(String, DnsMode)> {
            self.calls.lock().unwrap().clone()
        }
    }

    impl Connect for FakeNet {
        fn connect<'a>(
            &'a self,
            url: &'a url::Url,
            mode: DnsMode,
            timeout: Duration,
        ) -> BoxFuture<'a, Result<(Client, url::Url), CheckIssue>> {
            Box::pin(async move {
                // The same scheme and credential guard as production.
                if url.scheme() != "https" || !url.username().is_empty() || url.password().is_some()
                {
                    return Err(CheckIssue::InvalidUrl);
                }
                let host = url.host_str().ok_or(CheckIssue::InvalidUrl)?.to_owned();
                self.calls.lock().unwrap().push((host.clone(), mode));
                if let Some(issue) = self.dns.lock().unwrap().get(&(host.clone(), mode)) {
                    return Err(issue.clone());
                }
                let mut local = url::Url::parse(&format!("{}/{host}{}", self.base, url.path()))
                    .map_err(|_| CheckIssue::InvalidUrl)?;
                local.set_query(url.query());
                let client = Client::builder()
                    .redirect(reqwest::redirect::Policy::none())
                    .no_proxy()
                    .timeout(timeout)
                    .build()
                    .map_err(|_| CheckIssue::ClientInitialization)?;
                Ok((client, local))
            })
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakeNet;
    use super::*;
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    async fn reply(server: &MockServer, verb: &str, at: &str, response: ResponseTemplate) {
        Mock::given(method(verb))
            .and(path(at))
            .respond_with(response)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn head_404_or_5xx_is_confirmed_with_get_before_counting() {
        let server = MockServer::start().await;
        reply(&server, "HEAD", "/a.example/x", ResponseTemplate::new(404)).await;
        reply(&server, "GET", "/a.example/x", ResponseTemplate::new(200)).await;
        reply(&server, "HEAD", "/b.example/x", ResponseTemplate::new(503)).await;
        reply(&server, "GET", "/b.example/x", ResponseTemplate::new(200)).await;
        reply(&server, "HEAD", "/c.example/x", ResponseTemplate::new(404)).await;
        reply(&server, "GET", "/c.example/x", ResponseTemplate::new(404)).await;
        reply(&server, "HEAD", "/d.example/x", ResponseTemplate::new(502)).await;
        reply(&server, "GET", "/d.example/x", ResponseTemplate::new(500)).await;
        reply(&server, "HEAD", "/e.example/x", ResponseTemplate::new(410)).await;
        reply(&server, "GET", "/e.example/x", ResponseTemplate::new(410)).await;
        let net = FakeNet::new(&server.uri());
        for (host, kind) in [
            ("a.example", ProbeKind::Success),
            ("b.example", ProbeKind::Success),
            ("c.example", ProbeKind::Missing),
            ("d.example", ProbeKind::ServerError),
            ("e.example", ProbeKind::Missing),
        ] {
            let found = probe(
                &net,
                &format!("https://{host}/x"),
                false,
                Resolution::Fixed(DnsMode::System),
            )
            .await;
            assert_eq!(found.kind, kind, "{host}");
        }
        let gets = server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.method.as_str() == "GET")
            .count();
        assert_eq!(gets, 5);
    }

    #[tokio::test]
    async fn success_needs_no_get_and_redirects_are_resolved_again_each_hop() {
        let server = MockServer::start().await;
        reply(
            &server,
            "HEAD",
            "/start.example/go",
            ResponseTemplate::new(302).insert_header("location", "https://next.example/land?x=1"),
        )
        .await;
        reply(
            &server,
            "HEAD",
            "/next.example/land",
            ResponseTemplate::new(200),
        )
        .await;
        let net = FakeNet::new(&server.uri());
        let found = probe(
            &net,
            "https://start.example/go",
            false,
            Resolution::Fixed(DnsMode::Public),
        )
        .await;
        assert_eq!(found.kind, ProbeKind::Success);
        assert_eq!(found.url, "https://next.example/land?x=1");
        assert_eq!(
            net.calls(),
            [
                ("start.example".to_string(), DnsMode::Public),
                ("next.example".to_string(), DnsMode::Public)
            ]
        );
        assert!(server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .all(|request| request.method.as_str() == "HEAD"));
    }

    #[tokio::test]
    async fn redirect_limit_and_non_https_redirect_are_unknown() {
        let server = MockServer::start().await;
        for hop in 0..5 {
            reply(
                &server,
                "HEAD",
                &format!("/loop.example/{hop}"),
                ResponseTemplate::new(302).insert_header("location", format!("/{}", hop + 1)),
            )
            .await;
        }
        reply(
            &server,
            "HEAD",
            "/plain.example/x",
            ResponseTemplate::new(301).insert_header("location", "http://plain.example/y"),
        )
        .await;
        let net = FakeNet::new(&server.uri());
        let fixed = Resolution::Fixed(DnsMode::System);
        assert_eq!(
            probe(&net, "https://loop.example/0", false, fixed)
                .await
                .kind,
            ProbeKind::RedirectLimit
        );
        assert_eq!(
            probe(&net, "https://plain.example/x", false, fixed)
                .await
                .kind,
            ProbeKind::Issue(CheckIssue::InvalidUrl)
        );
    }

    #[tokio::test]
    async fn mainland_resolver_answer_is_final_but_its_outage_uses_the_ordinary_way() {
        let server = MockServer::start().await;
        reply(
            &server,
            "HEAD",
            "/mirror.example/j",
            ResponseTemplate::new(200),
        )
        .await;
        // Mainland DNS says the domain does not exist: failed, no second try.
        let net = FakeNet::new(&server.uri());
        net.fail(
            "mirror.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsNoSuchDomain,
        );
        let found = probe(&net, "https://mirror.example/j", true, Resolution::Auto).await;
        assert_eq!(found.kind, ProbeKind::Unresolvable);
        assert_eq!(found.mode, DnsMode::Mainland);
        assert_eq!(net.calls(), [("mirror.example".into(), DnsMode::Mainland)]);
        // No address at all counts the same in a public resolver.
        let net = FakeNet::new(&server.uri());
        net.fail("mirror.example", DnsMode::Mainland, CheckIssue::DnsEmpty);
        assert_eq!(
            probe(&net, "https://mirror.example/j", true, Resolution::Auto)
                .await
                .kind,
            ProbeKind::Unresolvable
        );
        // Unreachable, slow or malformed mainland resolver: ordinary path.
        for outage in [
            CheckIssue::PublicDnsFailed,
            CheckIssue::PublicDnsTimeout,
            CheckIssue::PublicDnsInvalidResponse,
            CheckIssue::PublicDnsResponseTooLarge,
        ] {
            let net = FakeNet::new(&server.uri());
            net.fail("mirror.example", DnsMode::Mainland, outage.clone());
            let found = probe(&net, "https://mirror.example/j", true, Resolution::Auto).await;
            assert_eq!(found.kind, ProbeKind::Success, "{outage:?}");
            assert_eq!(found.mode, DnsMode::System);
            assert_eq!(
                net.calls(),
                [
                    ("mirror.example".into(), DnsMode::Mainland),
                    ("mirror.example".into(), DnsMode::System)
                ]
            );
        }
        // A fixed fallback keeps the mode the user asked for.
        let net = FakeNet::new(&server.uri());
        net.fail(
            "mirror.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsFailed,
        );
        let found = probe(
            &net,
            "https://mirror.example/j",
            true,
            Resolution::Fixed(DnsMode::Public),
        )
        .await;
        assert_eq!(
            (found.kind, found.mode),
            (ProbeKind::Success, DnsMode::Public)
        );
    }

    #[tokio::test]
    async fn auto_resolution_switches_on_virtual_addresses_and_confirms_lookup_failures() {
        let server = MockServer::start().await;
        reply(
            &server,
            "HEAD",
            "/site.example/",
            ResponseTemplate::new(200),
        )
        .await;
        // Virtual address: public DNS for the rest of the check.
        let net = FakeNet::new(&server.uri());
        net.fail("site.example", DnsMode::System, CheckIssue::VirtualAddress);
        let found = probe(&net, "https://site.example/", false, Resolution::Auto).await;
        assert_eq!(
            (found.kind, found.mode),
            (ProbeKind::Success, DnsMode::Public)
        );
        // Virtual address, and public DNS says no such domain: failed.
        net.fail(
            "site.example",
            DnsMode::Public,
            CheckIssue::PublicDnsNoSuchDomain,
        );
        assert_eq!(
            probe(&net, "https://site.example/", false, Resolution::Auto)
                .await
                .kind,
            ProbeKind::Unresolvable
        );
        // System lookup failed; public DNS says it does not exist: failed.
        for system in [CheckIssue::DnsFailed, CheckIssue::DnsEmpty] {
            let net = FakeNet::new(&server.uri());
            net.fail("site.example", DnsMode::System, system.clone());
            net.fail(
                "site.example",
                DnsMode::Public,
                CheckIssue::PublicDnsNoSuchDomain,
            );
            let found = probe(&net, "https://site.example/", false, Resolution::Auto).await;
            assert_eq!(found.kind, ProbeKind::Unresolvable, "{system:?}");
            // Public DNS can resolve it (or is down): only a local problem.
            let net = FakeNet::new(&server.uri());
            net.fail("site.example", DnsMode::System, system.clone());
            assert_eq!(
                probe(&net, "https://site.example/", false, Resolution::Auto)
                    .await
                    .kind,
                ProbeKind::Issue(system.clone())
            );
            net.fail(
                "site.example",
                DnsMode::Public,
                CheckIssue::PublicDnsTimeout,
            );
            assert_eq!(
                probe(&net, "https://site.example/", false, Resolution::Auto)
                    .await
                    .kind,
                ProbeKind::Issue(system)
            );
        }
        // System DNS never decides "does not exist" on its own.
        let net = FakeNet::new(&server.uri());
        net.fail("site.example", DnsMode::System, CheckIssue::DnsEmpty);
        let found = probe(
            &net,
            "https://site.example/",
            false,
            Resolution::Fixed(DnsMode::System),
        )
        .await;
        assert_eq!(found.kind, ProbeKind::Issue(CheckIssue::DnsEmpty));
        assert_eq!(net.calls().len(), 1);
    }

    #[tokio::test]
    async fn a_redirect_to_a_missing_domain_is_not_blamed_on_the_target() {
        let server = MockServer::start().await;
        reply(
            &server,
            "HEAD",
            "/mirror.example/j",
            ResponseTemplate::new(302).insert_header("location", "https://gone.example/"),
        )
        .await;
        let net = FakeNet::new(&server.uri());
        net.fail(
            "gone.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsNoSuchDomain,
        );
        let found = probe(&net, "https://mirror.example/j", true, Resolution::Auto).await;
        assert_eq!(found.kind, ProbeKind::RedirectUnresolvable);
        assert_eq!(manual_outcome(&found.kind).0, "unknown");
    }
}
