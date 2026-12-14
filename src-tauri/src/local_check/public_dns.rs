use super::{validate_addresses, CheckIssue};
use futures_util::future::{BoxFuture, FutureExt, Shared};
use reqwest::Client;
use serde_json::Value;
use std::{
    collections::{HashMap, HashSet},
    net::{IpAddr, Ipv4Addr, SocketAddr},
    sync::{Arc, Mutex, MutexGuard, OnceLock},
    time::{Duration, Instant},
};

const MAX_BODY_BYTES: usize = 65_536;
const MAX_RECORDS: usize = 64;
const MAX_ALIASES: usize = 16;
const CONNECT_TIMEOUT: Duration = Duration::from_secs(4);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(6);
const ATTEMPT_TIMEOUT: Duration = Duration::from_secs(7);
const TOTAL_BUDGET: Duration = Duration::from_secs(12);
const MAX_ATTEMPTS: usize = 3;
const RETRY_PAUSE: Duration = Duration::from_millis(250);
const CACHE_TTL: Duration = Duration::from_secs(60);
const MAX_CACHE_ENTRIES: usize = 256;
/// The mainland resolver only goes first; when it does not answer in time,
/// the target check needs the rest of its budget for the ordinary lookup.
const MAINLAND_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(4);
const MAINLAND_TOTAL_BUDGET: Duration = Duration::from_secs(6);

/// The JSON DNS services in use. They agree on Status/TC/Answer/Authority but
/// differ in content type and in how the question is written.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Provider {
    /// Cloudflare: `application/dns-json`, `Question` is an array.
    Cloudflare,
    /// Alibaba public DNS (answers as a resolver in mainland China):
    /// `application/json`, `Question` is a single object.
    Alidns,
}

impl Provider {
    fn endpoint(self) -> &'static str {
        match self {
            Self::Cloudflare => "https://cloudflare-dns.com/dns-query",
            Self::Alidns => "https://dns.alidns.com/resolve",
        }
    }
    fn host(self) -> &'static str {
        match self {
            Self::Cloudflare => "cloudflare-dns.com",
            Self::Alidns => "dns.alidns.com",
        }
    }
    fn bootstrap(self) -> [SocketAddr; 2] {
        let [a, b] = match self {
            Self::Cloudflare => [Ipv4Addr::new(1, 1, 1, 1), Ipv4Addr::new(1, 0, 0, 1)],
            Self::Alidns => [Ipv4Addr::new(223, 5, 5, 5), Ipv4Addr::new(223, 6, 6, 6)],
        };
        [
            SocketAddr::new(IpAddr::V4(a), 443),
            SocketAddr::new(IpAddr::V4(b), 443),
        ]
    }
    fn content_type(self) -> &'static str {
        match self {
            Self::Cloudflare => "application/dns-json",
            Self::Alidns => "application/json",
        }
    }
}

type Lookup = Result<Vec<IpAddr>, CheckIssue>;
type PendingLookup = Shared<BoxFuture<'static, Lookup>>;

struct Resolver {
    client: Client,
    provider: Provider,
    #[cfg(test)]
    test_endpoint: Option<String>,
}

impl Resolver {
    #[cfg(test)]
    fn new() -> Result<Self, CheckIssue> {
        Self::new_for(Provider::Cloudflare)
    }

    fn new_for(provider: Provider) -> Result<Self, CheckIssue> {
        // The fixed HTTPS hostname supplies SNI/certificate verification. Its
        // fixed bootstrap addresses avoid consulting a system fake-IP resolver.
        let client = Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .https_only(true)
            .connect_timeout(CONNECT_TIMEOUT)
            .timeout(REQUEST_TIMEOUT)
            .resolve_to_addrs(provider.host(), &provider.bootstrap())
            .build()
            .map_err(|_| CheckIssue::ClientInitialization)?;
        Ok(Self {
            client,
            provider,
            #[cfg(test)]
            test_endpoint: None,
        })
    }

    fn endpoint(&self) -> &str {
        #[cfg(test)]
        if let Some(endpoint) = self.test_endpoint.as_deref() {
            return endpoint;
        }
        self.provider.endpoint()
    }

    async fn query(&self, host: &str, record_type: u16) -> Result<Vec<IpAddr>, CheckIssue> {
        let kind = if record_type == 1 { "A" } else { "AAAA" };
        // Only the hostname and record type leave the app. Never send a target
        // URL's path, query, fragment, referral code or credentials to DNS.
        let mut response = self
            .client
            .get(self.endpoint())
            .query(&[("name", host), ("type", kind)])
            .header(reqwest::header::ACCEPT, self.provider.content_type())
            .send()
            .await
            .map_err(transport_issue)?;
        if response.status() != reqwest::StatusCode::OK {
            return Err(CheckIssue::PublicDnsFailed);
        }
        let content_type = response
            .headers()
            .get(reqwest::header::CONTENT_TYPE)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.split(';').next())
            .map(str::trim);
        if content_type != Some(self.provider.content_type()) {
            return Err(CheckIssue::PublicDnsInvalidResponse);
        }
        if response
            .content_length()
            .is_some_and(|length| length > MAX_BODY_BYTES as u64)
        {
            return Err(CheckIssue::PublicDnsResponseTooLarge);
        }
        let mut body = Vec::new();
        while let Some(chunk) = response.chunk().await.map_err(transport_issue)? {
            if body.len().saturating_add(chunk.len()) > MAX_BODY_BYTES {
                return Err(CheckIssue::PublicDnsResponseTooLarge);
            }
            body.extend_from_slice(&chunk);
        }
        parse_answer_as(&body, host, record_type, self.provider)
    }

    /// One attempt: both families, strict parsing and address validation.
    async fn resolve_ips(&self, host: &str) -> Lookup {
        let host = public_host(host)?;
        // Require both query results. A successful family must not conceal an
        // error, malformed record, private address or virtual address in the other.
        let (v4, v6) = tokio::join!(self.query(&host, 1), self.query(&host, 28));
        let (v4, v6) = combine_families(v4, v6)?;
        let mut ips: Vec<_> = v4.into_iter().chain(v6).collect();
        ips.sort_unstable();
        ips.dedup();
        let probe: Vec<_> = ips.iter().map(|ip| SocketAddr::new(*ip, 0)).collect();
        validate_addresses(&probe)?;
        Ok(ips)
    }

    /// Single-attempt resolution (no retry, cache or sharing).
    #[cfg(test)]
    async fn resolve(&self, host: &str, port: u16) -> Result<Vec<SocketAddr>, CheckIssue> {
        Ok(self
            .resolve_ips(host)
            .await?
            .into_iter()
            .map(|ip| SocketAddr::new(ip, port))
            .collect())
    }

    #[cfg(test)]
    fn for_test(endpoint: String, timeout: Duration) -> Self {
        Self::for_test_as(Provider::Cloudflare, endpoint, timeout)
    }

    #[cfg(test)]
    fn for_test_as(provider: Provider, endpoint: String, timeout: Duration) -> Self {
        Self {
            client: Client::builder()
                .redirect(reqwest::redirect::Policy::none())
                .no_proxy()
                .timeout(timeout)
                .build()
                .unwrap(),
            provider,
            test_endpoint: Some(endpoint),
        }
    }
}

/// "No such domain" holds only when the other family agrees or is empty; any
/// other failure in either family wins, so an outage is never read as NXDOMAIN.
fn combine_families(v4: Lookup, v6: Lookup) -> Result<(Vec<IpAddr>, Vec<IpAddr>), CheckIssue> {
    use CheckIssue::PublicDnsNoSuchDomain as Missing;
    match (v4, v6) {
        (Ok(v4), Ok(v6)) => Ok((v4, v6)),
        (Err(issue), _) | (_, Err(issue)) if issue != Missing => Err(issue),
        (Err(_), Err(_)) => Err(Missing),
        (Err(_), Ok(other)) | (Ok(other), Err(_)) => Err(if other.is_empty() {
            Missing
        } else {
            CheckIssue::PublicDnsInvalidResponse
        }),
    }
}

/// Retry, short success cache and in-flight sharing around single attempts.
/// One process-wide instance lets HTTPS connections to the resolver be reused.
struct CachedResolver {
    resolver: Resolver,
    ttl: Duration,
    attempt_timeout: Duration,
    total_budget: Duration,
    cache: Mutex<HashMap<String, (Instant, Vec<IpAddr>)>>,
    in_flight: Mutex<HashMap<String, PendingLookup>>,
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn retryable(issue: &CheckIssue) -> bool {
    matches!(
        issue,
        CheckIssue::PublicDnsTimeout | CheckIssue::PublicDnsFailed
    )
}

impl CachedResolver {
    fn new(resolver: Resolver, ttl: Duration) -> Self {
        Self::with_budget(resolver, ttl, ATTEMPT_TIMEOUT, TOTAL_BUDGET)
    }

    fn with_budget(
        resolver: Resolver,
        ttl: Duration,
        attempt_timeout: Duration,
        total_budget: Duration,
    ) -> Self {
        Self {
            resolver,
            ttl,
            attempt_timeout,
            total_budget,
            cache: Mutex::new(HashMap::new()),
            in_flight: Mutex::new(HashMap::new()),
        }
    }

    async fn resolve(
        self: &Arc<Self>,
        host: &str,
        port: u16,
    ) -> Result<Vec<SocketAddr>, CheckIssue> {
        let host = public_host(host)?;
        let pending = {
            // Check the cache under the in-flight lock: a finishing lookup stores
            // its result before it leaves the in-flight table.
            let mut in_flight = lock(&self.in_flight);
            if let Some(ips) = self.cached(&host) {
                return with_port(ips, port);
            }
            match in_flight.get(&host) {
                Some(pending) => pending.clone(),
                None => {
                    let pending = self.start(host.clone());
                    in_flight.insert(host, pending.clone());
                    pending
                }
            }
        };
        // Polled at once, with the table released: this is what spawns the
        // lookup task when this call created the entry.
        with_port(pending.await?, port)
    }

    fn cached(&self, host: &str) -> Option<Vec<IpAddr>> {
        let mut cache = lock(&self.cache);
        match cache.get(host) {
            Some((expires, ips)) if *expires > Instant::now() => Some(ips.clone()),
            Some(_) => {
                cache.remove(host);
                None
            }
            None => None,
        }
    }

    fn store(&self, host: &str, ips: Vec<IpAddr>) {
        let now = Instant::now();
        let mut cache = lock(&self.cache);
        cache.retain(|_, (expires, _)| *expires > now);
        if cache.len() >= MAX_CACHE_ENTRIES {
            if let Some(oldest) = cache
                .iter()
                .min_by_key(|(_, (expires, _))| *expires)
                .map(|(name, _)| name.clone())
            {
                cache.remove(&oldest);
            }
        }
        cache.insert(host.to_owned(), (now + self.ttl, ips));
    }

    /// The lookup runs as its own task, so a caller that gives up early does
    /// not cancel it for other callers or lose a result that arrives later.
    fn start(self: &Arc<Self>, host: String) -> PendingLookup {
        // Dropped when the task ends for any reason, including a panic or a
        // runtime that stops midway; a dead lookup must not stay in the table
        // and keep answering for its host.
        struct Leave(Arc<CachedResolver>, String);
        impl Drop for Leave {
            fn drop(&mut self) {
                // Release the table before the removed entry itself is dropped.
                let removed = lock(&self.0.in_flight).remove(&self.1);
                drop(removed);
            }
        }
        let leave = Leave(Arc::clone(self), host);
        // The task is spawned on the first poll, which `resolve` does right
        // after releasing the table. Spawning here, under that lock, could
        // drop the task (and `leave`) on the spot if the runtime is stopping.
        async move {
            let task = tokio::spawn(async move {
                let Leave(this, host) = &leave;
                let result = this.lookup_with_retry(host).await;
                if let Ok(ips) = &result {
                    // Stored before `leave` drops: see the lock order in `resolve`.
                    this.store(host, ips.clone());
                }
                result
            });
            task.await.unwrap_or(Err(CheckIssue::PublicDnsFailed))
        }
        .boxed()
        .shared()
    }

    async fn lookup_with_retry(&self, host: &str) -> Lookup {
        let attempts = async {
            let mut attempt = 1;
            loop {
                let result =
                    tokio::time::timeout(self.attempt_timeout, self.resolver.resolve_ips(host))
                        .await
                        .unwrap_or(Err(CheckIssue::PublicDnsTimeout));
                match result {
                    Err(issue) if retryable(&issue) && attempt < MAX_ATTEMPTS => {
                        attempt += 1;
                        tokio::time::sleep(RETRY_PAUSE).await;
                    }
                    other => return other,
                }
            }
        };
        tokio::time::timeout(self.total_budget, attempts)
            .await
            .unwrap_or(Err(CheckIssue::PublicDnsTimeout))
    }

    #[cfg(test)]
    fn for_test(resolver: Resolver, ttl: Duration) -> Arc<Self> {
        Arc::new(Self::new(resolver, ttl))
    }
}

fn with_port(ips: Vec<IpAddr>, port: u16) -> Result<Vec<SocketAddr>, CheckIssue> {
    let addresses: Vec<_> = ips
        .into_iter()
        .map(|ip| SocketAddr::new(ip, port))
        .collect();
    // Cached answers pass the same address guard as fresh ones.
    validate_addresses(&addresses)?;
    Ok(addresses)
}

/// One process-wide instance per provider: each keeps its own cache,
/// retries, in-flight sharing and HTTPS connection.
fn shared_resolver(provider: Provider) -> Result<Arc<CachedResolver>, CheckIssue> {
    static CLOUDFLARE: OnceLock<Arc<CachedResolver>> = OnceLock::new();
    static ALIDNS: OnceLock<Arc<CachedResolver>> = OnceLock::new();
    let slot = match provider {
        Provider::Cloudflare => &CLOUDFLARE,
        Provider::Alidns => &ALIDNS,
    };
    if let Some(shared) = slot.get() {
        return Ok(Arc::clone(shared));
    }
    let resolver = Resolver::new_for(provider)?;
    let built = Arc::new(match provider {
        Provider::Cloudflare => CachedResolver::new(resolver, CACHE_TTL),
        Provider::Alidns => CachedResolver::with_budget(
            resolver,
            CACHE_TTL,
            MAINLAND_ATTEMPT_TIMEOUT,
            MAINLAND_TOTAL_BUDGET,
        ),
    });
    Ok(Arc::clone(slot.get_or_init(|| built)))
}

pub(super) async fn resolve(host: &str, port: u16) -> Result<Vec<SocketAddr>, CheckIssue> {
    // Reject local/reserved names before constructing a network request.
    public_host(host)?;
    shared_resolver(Provider::Cloudflare)?
        .resolve(host, port)
        .await
}

/// Resolves through the mainland public resolver (see [`Provider::Alidns`]).
pub(super) async fn resolve_mainland(host: &str, port: u16) -> Result<Vec<SocketAddr>, CheckIssue> {
    public_host(host)?;
    shared_resolver(Provider::Alidns)?.resolve(host, port).await
}

fn transport_issue(error: reqwest::Error) -> CheckIssue {
    if error.is_timeout() {
        CheckIssue::PublicDnsTimeout
    } else {
        CheckIssue::PublicDnsFailed
    }
}

fn dns_name(value: &str) -> Result<String, CheckIssue> {
    let value = value.strip_suffix('.').unwrap_or(value);
    if value.is_empty()
        || value.len() > 253
        || value.split('.').any(|label| {
            label.is_empty()
                || label.len() > 63
                || label.starts_with('-')
                || label.ends_with('-')
                || !label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    {
        return Err(CheckIssue::PublicDnsInvalidResponse);
    }
    Ok(value.to_ascii_lowercase())
}

fn public_host(host: &str) -> Result<String, CheckIssue> {
    let host = dns_name(host).map_err(|_| CheckIssue::InvalidUrl)?;
    if !host.contains('.')
        || [
            "localhost",
            "local",
            "internal",
            "home.arpa",
            "invalid",
            "test",
        ]
        .iter()
        .any(|suffix| host == *suffix || host.ends_with(&format!(".{suffix}")))
    {
        return Err(CheckIssue::NonPublicAddress);
    }
    Ok(host)
}

#[cfg(test)]
fn parse_answer(body: &[u8], host: &str, record_type: u16) -> Result<Vec<IpAddr>, CheckIssue> {
    parse_answer_as(body, host, record_type, Provider::Cloudflare)
}

fn parse_answer_as(
    body: &[u8],
    host: &str,
    record_type: u16,
    provider: Provider,
) -> Result<Vec<IpAddr>, CheckIssue> {
    if body.len() > MAX_BODY_BYTES {
        return Err(CheckIssue::PublicDnsResponseTooLarge);
    }
    let payload: Value =
        serde_json::from_slice(body).map_err(|_| CheckIssue::PublicDnsInvalidResponse)?;
    // 0 = answer (possibly without records), 3 = NXDOMAIN; anything else is
    // a resolver failure that says nothing about the domain.
    let status = payload["Status"]
        .as_u64()
        .filter(|status| *status == 0 || *status == 3)
        .ok_or(CheckIssue::PublicDnsInvalidResponse)?;
    if payload["TC"].as_bool() != Some(false) {
        return Err(CheckIssue::PublicDnsInvalidResponse);
    }
    let question = match provider {
        Provider::Cloudflare => match payload["Question"].as_array() {
            Some(questions) if questions.len() == 1 => &questions[0],
            _ => return Err(CheckIssue::PublicDnsInvalidResponse),
        },
        Provider::Alidns => match &payload["Question"] {
            question @ Value::Object(_) => question,
            _ => return Err(CheckIssue::PublicDnsInvalidResponse),
        },
    };
    let host = dns_name(host)?;
    if question["type"].as_u64() != Some(record_type as u64)
        || dns_name(
            question["name"]
                .as_str()
                .ok_or(CheckIssue::PublicDnsInvalidResponse)?,
        )? != host
    {
        return Err(CheckIssue::PublicDnsInvalidResponse);
    }
    let mut total_records = 0usize;
    for field in ["Answer", "Authority", "Additional"] {
        if let Some(records) = payload.get(field) {
            total_records += records
                .as_array()
                .ok_or(CheckIssue::PublicDnsInvalidResponse)?
                .len();
        }
    }
    if total_records > MAX_RECORDS {
        return Err(CheckIssue::PublicDnsResponseTooLarge);
    }
    if status == 3 {
        // The records of an NXDOMAIN answer (usually the zone's SOA) are not
        // needed: the question above already matched this host and type.
        return Err(CheckIssue::PublicDnsNoSuchDomain);
    }
    let Some(answers) = payload.get("Answer") else {
        return Ok(Vec::new());
    };
    let answers = answers
        .as_array()
        .ok_or(CheckIssue::PublicDnsInvalidResponse)?;
    let mut aliases = HashMap::new();
    let mut addresses = Vec::new();
    for answer in answers {
        let name = dns_name(
            answer["name"]
                .as_str()
                .ok_or(CheckIssue::PublicDnsInvalidResponse)?,
        )?;
        if !answer["TTL"]
            .as_u64()
            .is_some_and(|ttl| ttl <= u32::MAX as u64)
        {
            return Err(CheckIssue::PublicDnsInvalidResponse);
        }
        let data = answer["data"]
            .as_str()
            .ok_or(CheckIssue::PublicDnsInvalidResponse)?;
        match answer["type"].as_u64() {
            Some(5) => {
                let target = dns_name(data)?;
                if aliases
                    .insert(name, target.clone())
                    .is_some_and(|old| old != target)
                {
                    return Err(CheckIssue::PublicDnsInvalidResponse);
                }
            }
            Some(kind) if kind == record_type as u64 => {
                let ip: IpAddr = data
                    .parse()
                    .map_err(|_| CheckIssue::PublicDnsInvalidResponse)?;
                if (record_type == 1 && !ip.is_ipv4()) || (record_type == 28 && !ip.is_ipv6()) {
                    return Err(CheckIssue::PublicDnsInvalidResponse);
                }
                addresses.push((name, ip));
            }
            _ => return Err(CheckIssue::PublicDnsInvalidResponse),
        }
    }
    let mut terminal = host;
    let mut visited = HashSet::new();
    while let Some(target) = aliases.get(&terminal) {
        if !visited.insert(terminal.clone()) || visited.len() > MAX_ALIASES {
            return Err(CheckIssue::PublicDnsInvalidResponse);
        }
        terminal = target.clone();
    }
    if aliases.keys().any(|name| !visited.contains(name))
        || addresses.iter().any(|(name, _)| name != &terminal)
    {
        return Err(CheckIssue::PublicDnsInvalidResponse);
    }
    Ok(addresses.into_iter().map(|(_, ip)| ip).collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use wiremock::{
        matchers::{method, path, query_param},
        Mock, MockServer, ResponseTemplate,
    };

    fn answer(kind: u16, ips: &[&str]) -> Value {
        json!({
            "Status": 0, "TC": false,
            "Question": [{"name": "example.org.", "type": kind}],
            "Answer": ips.iter().map(|ip| json!({"name": "example.org.", "type":kind,"TTL":300,"data":ip})).collect::<Vec<_>>()
        })
    }

    fn parse(value: Value, kind: u16) -> Result<Vec<IpAddr>, CheckIssue> {
        parse_answer(&serde_json::to_vec(&value).unwrap(), "example.org", kind)
    }

    fn dns_response(value: Value) -> ResponseTemplate {
        ResponseTemplate::new(200).set_body_raw(value.to_string(), "application/dns-json")
    }

    async fn mount_answer(server: &MockServer, kind: &str, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path("/dns-query"))
            .and(query_param("name", "example.org"))
            .and(query_param("type", kind))
            .respond_with(response)
            .mount(server)
            .await;
    }

    fn resolver(server: &MockServer) -> Resolver {
        Resolver::for_test(
            format!("{}/dns-query", server.uri()),
            Duration::from_secs(1),
        )
    }

    #[test]
    fn strict_parser_accepts_ipv4_ipv6_nodata_and_order_independent_cname_chain() {
        assert_eq!(
            parse(answer(1, &["1.1.1.1"]), 1).unwrap(),
            vec!["1.1.1.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            parse(answer(28, &["2606:4700:4700::1111"]), 28).unwrap(),
            vec!["2606:4700:4700::1111".parse::<IpAddr>().unwrap()]
        );
        assert!(parse(answer(28, &[]), 28).unwrap().is_empty());
        let mut nodata = answer(28, &[]);
        nodata.as_object_mut().unwrap().remove("Answer");
        assert!(parse(nodata, 28).unwrap().is_empty());
        let mut chained = answer(1, &[]);
        chained["Question"][0]["name"] = json!("EXAMPLE.ORG.");
        chained["Answer"] = json!([
            {"name":"final.example.org.","type":1,"TTL":300,"data":"1.1.1.1"},
            {"name":"cdn.example.org.","type":5,"TTL":300,"data":"final.example.org."},
            {"name":"example.org.","type":5,"TTL":300,"data":"cdn.example.org."}
        ]);
        assert_eq!(
            parse(chained, 1).unwrap(),
            vec!["1.1.1.1".parse::<IpAddr>().unwrap()]
        );
    }

    #[test]
    fn strict_parser_rejects_errors_truncation_mismatches_and_malformed_records() {
        let base = answer(1, &["1.1.1.1"]);
        let mut invalid = Vec::new();
        for (field, value) in [
            // Status 3 (NXDOMAIN) has its own result: see the next test.
            ("Status", json!(2)),
            ("Status", json!(5)),
            ("Status", json!("0")),
            ("Status", json!("3")),
            ("TC", json!(true)),
            ("TC", Value::Null),
            ("Question", json!([])),
            ("Answer", Value::Null),
            ("Authority", json!({})),
        ] {
            let mut changed = base.clone();
            changed[field] = value;
            invalid.push(changed);
        }
        for (field, value) in [("name", json!("other.example.org")), ("type", json!(28))] {
            let mut changed = base.clone();
            changed["Question"][0][field] = value;
            invalid.push(changed);
        }
        for (field, value) in [
            ("name", json!("unrelated.example.org.")),
            ("name", json!("bad..example.org")),
            ("type", json!(28)),
            ("type", json!("1")),
            ("TTL", json!(-1)),
            ("TTL", json!(u64::MAX)),
            ("TTL", Value::Null),
            ("data", json!("2606:4700:4700::1111")),
            ("data", json!("127.1")),
            ("data", json!("1.1.1.1 junk")),
            ("data", Value::Null),
        ] {
            let mut changed = base.clone();
            changed["Answer"][0][field] = value;
            invalid.push(changed);
        }
        for value in invalid {
            assert_eq!(
                parse(value.clone(), 1),
                Err(CheckIssue::PublicDnsInvalidResponse),
                "{value}"
            );
        }
        assert_eq!(
            parse(answer(28, &["1.1.1.1"]), 28),
            Err(CheckIssue::PublicDnsInvalidResponse)
        );
        assert_eq!(
            parse_answer(b"not-json", "example.org", 1),
            Err(CheckIssue::PublicDnsInvalidResponse)
        );
        assert_eq!(
            parse_answer(b"[]", "example.org", 1),
            Err(CheckIssue::PublicDnsInvalidResponse)
        );
    }

    fn nxdomain(kind: u16) -> Value {
        json!({
            "Status": 3, "TC": false,
            "Question": [{"name": "example.org.", "type": kind}],
            "Authority": [{"name":"org.","type":6,"TTL":900,"data":"a0.org.afilias-nst.info. noc.afilias-nst.info. 1 1800 900 604800 86400"}]
        })
    }

    fn alidns(kind: u16, ips: &[&str]) -> Value {
        json!({
            "Status": 0, "TC": false, "RD": true, "RA": true, "AD": false, "CD": false,
            "Question": {"name": "example.org.", "type": kind},
            "Answer": ips.iter().map(|ip| json!({"name": "example.org.", "type":kind,"TTL":300,"data":ip})).collect::<Vec<_>>()
        })
    }

    fn parse_ali(value: Value, kind: u16) -> Result<Vec<IpAddr>, CheckIssue> {
        parse_answer_as(
            &serde_json::to_vec(&value).unwrap(),
            "example.org",
            kind,
            Provider::Alidns,
        )
    }

    #[test]
    fn status_3_is_no_such_domain_only_after_the_answer_shape_checks_pass() {
        for kind in [1, 28] {
            assert_eq!(
                parse(nxdomain(kind), kind),
                Err(CheckIssue::PublicDnsNoSuchDomain)
            );
        }
        // The reported case: the name is a CNAME whose target no longer
        // exists. The answer keeps the alias; the status decides.
        let mut dangling = nxdomain(1);
        dangling["Answer"] =
            json!([{"name":"example.org.","type":5,"TTL":600,"data":"gone.example.net."}]);
        assert_eq!(
            parse(dangling.clone(), 1),
            Err(CheckIssue::PublicDnsNoSuchDomain)
        );
        dangling["Question"] = json!({"name":"example.org.","type":1});
        assert_eq!(
            parse_ali(dangling, 1),
            Err(CheckIssue::PublicDnsNoSuchDomain)
        );
        // NXDOMAIN without any records is still NXDOMAIN.
        let mut bare = nxdomain(1);
        bare.as_object_mut().unwrap().remove("Authority");
        assert_eq!(parse(bare, 1), Err(CheckIssue::PublicDnsNoSuchDomain));
        // The question, TC and record-list shape are still checked first.
        let mut invalid = Vec::new();
        for (field, value) in [
            ("TC", json!(true)),
            ("TC", Value::Null),
            ("Question", json!([])),
            ("Question", json!({"name":"example.org.","type":1})),
            ("Authority", json!({})),
            ("Answer", json!("none")),
        ] {
            let mut changed = nxdomain(1);
            changed[field] = value;
            invalid.push(changed);
        }
        for (field, value) in [("name", json!("other.example.org.")), ("type", json!(28))] {
            let mut changed = nxdomain(1);
            changed["Question"][0][field] = value;
            invalid.push(changed);
        }
        for value in invalid {
            assert_eq!(
                parse(value.clone(), 1),
                Err(CheckIssue::PublicDnsInvalidResponse),
                "{value}"
            );
        }
        let mut crowded = nxdomain(1);
        crowded["Additional"] = json!(vec![json!({}); MAX_RECORDS]);
        assert_eq!(
            parse(crowded, 1),
            Err(CheckIssue::PublicDnsResponseTooLarge)
        );
    }

    #[test]
    fn alidns_answers_use_an_object_question_and_a_trailing_dot() {
        assert_eq!(
            parse_ali(alidns(1, &["1.1.1.1"]), 1).unwrap(),
            vec!["1.1.1.1".parse::<IpAddr>().unwrap()]
        );
        assert_eq!(
            parse_ali(alidns(28, &["2606:4700:4700::1111"]), 28).unwrap(),
            vec!["2606:4700:4700::1111".parse::<IpAddr>().unwrap()]
        );
        let mut without_dot = alidns(1, &["1.1.1.1"]);
        without_dot["Question"]["name"] = json!("EXAMPLE.org");
        assert!(parse_ali(without_dot, 1).is_ok());
        let mut chained = alidns(1, &[]);
        chained["Answer"] = json!([
            {"name":"example.org.","type":5,"TTL":600,"data":"edge.example.net."},
            {"name":"edge.example.net.","type":1,"TTL":60,"data":"1.1.1.1"}
        ]);
        assert_eq!(parse_ali(chained, 1).unwrap().len(), 1);
        let mut missing = alidns(1, &[]);
        missing["Status"] = json!(3);
        missing.as_object_mut().unwrap().remove("Answer");
        assert_eq!(
            parse_ali(missing, 1),
            Err(CheckIssue::PublicDnsNoSuchDomain)
        );
        // Each provider's question shape is accepted only from that provider.
        assert_eq!(
            parse(alidns(1, &["1.1.1.1"]), 1),
            Err(CheckIssue::PublicDnsInvalidResponse)
        );
        assert_eq!(
            parse_ali(answer(1, &["1.1.1.1"]), 1),
            Err(CheckIssue::PublicDnsInvalidResponse)
        );
    }

    #[test]
    fn alidns_malformed_answers_are_rejected_like_cloudflare_ones() {
        let base = alidns(1, &["1.1.1.1"]);
        let mut invalid = Vec::new();
        for (field, value) in [
            ("Status", json!(2)),
            ("Status", json!("0")),
            ("TC", json!(true)),
            ("TC", Value::Null),
            ("Question", Value::Null),
            ("Question", json!("example.org.")),
            ("Question", json!([{"name":"example.org.","type":1}])),
            ("Answer", Value::Null),
            ("Authority", json!({})),
        ] {
            let mut changed = base.clone();
            changed[field] = value;
            invalid.push(changed);
        }
        for (field, value) in [
            ("name", json!("other.example.org.")),
            ("name", Value::Null),
            ("type", json!(28)),
            ("type", json!("1")),
        ] {
            let mut changed = base.clone();
            changed["Question"][field] = value;
            invalid.push(changed);
        }
        for (field, value) in [
            ("name", json!("unrelated.example.org.")),
            ("type", json!(28)),
            ("TTL", json!(-1)),
            ("data", json!("1.1.1.1 junk")),
            ("data", json!("2606:4700:4700::1111")),
        ] {
            let mut changed = base.clone();
            changed["Answer"][0][field] = value;
            invalid.push(changed);
        }
        for value in invalid {
            assert_eq!(
                parse_ali(value.clone(), 1),
                Err(CheckIssue::PublicDnsInvalidResponse),
                "{value}"
            );
        }
        let mut crowded = base.clone();
        crowded["Answer"] = json!(vec![
            json!({"name":"example.org.","type":1,"TTL":1,"data":"1.1.1.1"});
            MAX_RECORDS + 1
        ]);
        assert_eq!(
            parse_ali(crowded, 1),
            Err(CheckIssue::PublicDnsResponseTooLarge)
        );
        assert_eq!(
            parse_answer_as(b"not-json", "example.org", 1, Provider::Alidns),
            Err(CheckIssue::PublicDnsInvalidResponse)
        );
    }

    fn ali_resolver(server: &MockServer) -> Resolver {
        Resolver::for_test_as(
            Provider::Alidns,
            format!("{}/resolve", server.uri()),
            Duration::from_secs(1),
        )
    }

    async fn mount_ali(server: &MockServer, kind: &str, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path("/resolve"))
            .and(query_param("name", "example.org"))
            .and(query_param("type", kind))
            .respond_with(response)
            .mount(server)
            .await;
    }

    #[tokio::test]
    async fn alidns_queries_over_http_accept_only_its_own_content_type() {
        let server = MockServer::start().await;
        mount_ali(
            &server,
            "A",
            ResponseTemplate::new(200)
                .set_body_raw(alidns(1, &["1.1.1.1"]).to_string(), "application/json"),
        )
        .await;
        mount_ali(
            &server,
            "AAAA",
            ResponseTemplate::new(200)
                .set_body_raw(alidns(28, &[]).to_string(), "application/json"),
        )
        .await;
        assert_eq!(
            ali_resolver(&server).resolve("example.org", 443).await,
            Ok(vec!["1.1.1.1:443".parse().unwrap()])
        );
        for request in server.received_requests().await.unwrap() {
            let query: HashMap<_, _> = request.url.query_pairs().collect();
            assert_eq!(query.len(), 2);
            assert_eq!(request.headers["accept"], "application/json");
            assert!(!request.headers.contains_key("cookie"));
        }
        // The Cloudflare content type is not accepted from this provider.
        let server = MockServer::start().await;
        mount_ali(&server, "A", dns_response(alidns(1, &["1.1.1.1"]))).await;
        mount_ali(&server, "AAAA", dns_response(alidns(28, &[]))).await;
        assert_eq!(
            ali_resolver(&server).resolve("example.org", 443).await,
            Err(CheckIssue::PublicDnsInvalidResponse)
        );
    }

    #[tokio::test]
    async fn no_such_domain_needs_both_families_to_agree_and_is_never_retried_or_cached() {
        let ali = |value: Value| {
            ResponseTemplate::new(200).set_body_raw(value.to_string(), "application/json")
        };
        let mut nx_a = nxdomain(1);
        nx_a["Question"] = json!({"name":"example.org.","type":1});
        let mut nx_aaaa = nxdomain(28);
        nx_aaaa["Question"] = json!({"name":"example.org.","type":28});
        for (v4, v6, expected) in [
            (
                ali(nx_a.clone()),
                ali(nx_aaaa.clone()),
                CheckIssue::PublicDnsNoSuchDomain,
            ),
            (
                ali(nx_a.clone()),
                ali(alidns(28, &[])),
                CheckIssue::PublicDnsNoSuchDomain,
            ),
            // One family has an address: contradictory, not "does not exist".
            (
                ali(nx_a.clone()),
                ali(alidns(28, &["2606:4700:4700::1111"])),
                CheckIssue::PublicDnsInvalidResponse,
            ),
            // An outage in the other family is never turned into NXDOMAIN.
            (
                ali(nx_a.clone()),
                ResponseTemplate::new(503),
                CheckIssue::PublicDnsFailed,
            ),
            (
                ResponseTemplate::new(200).set_body_raw("x", "application/json"),
                ali(nx_aaaa.clone()),
                CheckIssue::PublicDnsInvalidResponse,
            ),
        ] {
            let server = MockServer::start().await;
            mount_ali(&server, "A", v4).await;
            mount_ali(&server, "AAAA", v6).await;
            let layer = CachedResolver::for_test(ali_resolver(&server), CACHE_TTL);
            assert_eq!(
                layer.resolve("example.org", 443).await,
                Err(expected.clone())
            );
            if expected != CheckIssue::PublicDnsFailed {
                assert_eq!(requests_of(&server, "A").await, 1, "{expected:?}");
                // Not cached: the next lookup asks again.
                assert_eq!(
                    layer.resolve("example.org", 443).await,
                    Err(expected.clone())
                );
                assert_eq!(requests_of(&server, "A").await, 2, "{expected:?}");
            }
        }
        assert!(!retryable(&CheckIssue::PublicDnsNoSuchDomain));
    }

    #[test]
    fn strict_parser_rejects_cname_cycles_branches_and_unrelated_addresses() {
        for records in [
            json!([
                {"name":"example.org.","type":5,"TTL":300,"data":"cdn.example.org."},
                {"name":"cdn.example.org.","type":5,"TTL":300,"data":"example.org."}
            ]),
            json!([
                {"name":"example.org.","type":5,"TTL":300,"data":"first.example.org."},
                {"name":"example.org.","type":5,"TTL":300,"data":"second.example.org."}
            ]),
            json!([
                {"name":"unrelated.example.org.","type":5,"TTL":300,"data":"cdn.example.org."},
                {"name":"example.org.","type":1,"TTL":300,"data":"1.1.1.1"}
            ]),
            json!([
                {"name":"example.org.","type":5,"TTL":300,"data":"cdn.example.org."},
                {"name":"unrelated.example.org.","type":1,"TTL":300,"data":"1.1.1.1"}
            ]),
        ] {
            let mut value = answer(1, &[]);
            value["Answer"] = records;
            assert_eq!(parse(value, 1), Err(CheckIssue::PublicDnsInvalidResponse));
        }
        let mut value = answer(1, &[]);
        value["Answer"] = Value::Array((0..=MAX_ALIASES).map(|i| json!({
            "name":if i == 0 { "example.org".to_owned() } else {format!("c{i}.example.org")},
            "type":5,"TTL":300,"data":format!("c{}.example.org", i + 1)
        })).collect());
        assert_eq!(parse(value, 1), Err(CheckIssue::PublicDnsInvalidResponse));
    }

    #[test]
    fn strict_parser_bounds_body_and_total_record_count() {
        assert_eq!(
            parse_answer(&vec![b' '; MAX_BODY_BYTES + 1], "example.org", 1),
            Err(CheckIssue::PublicDnsResponseTooLarge)
        );
        let mut value = answer(1, &["1.1.1.1"]);
        value["Additional"] = json!(vec![json!({}); MAX_RECORDS]);
        assert_eq!(parse(value, 1), Err(CheckIssue::PublicDnsResponseTooLarge));
    }

    #[tokio::test]
    async fn public_queries_send_only_host_and_type_and_merge_both_families() {
        let server = MockServer::start().await;
        mount_answer(&server, "A", dns_response(answer(1, &["1.1.1.1"]))).await;
        mount_answer(
            &server,
            "AAAA",
            dns_response(answer(28, &["2606:4700:4700::1111"])),
        )
        .await;
        let target =
            url::Url::parse("https://example.org/private-path?code=synthetic-secret#fragment")
                .unwrap();
        let addresses = resolver(&server)
            .resolve(target.host_str().unwrap(), 8443)
            .await
            .unwrap();
        assert_eq!(addresses.len(), 2);
        assert!(addresses.iter().all(|address| address.port() == 8443));
        let requests = server.received_requests().await.unwrap();
        assert_eq!(requests.len(), 2);
        for request in requests {
            let query: HashMap<_, _> = request.url.query_pairs().collect();
            assert_eq!(query.len(), 2);
            assert_eq!(query["name"], "example.org");
            assert!(matches!(query["type"].as_ref(), "A" | "AAAA"));
            assert!(!request.url.as_str().contains("synthetic-secret"));
            assert!(!request.url.as_str().contains("private-path"));
            assert_eq!(request.headers["accept"], "application/dns-json");
            assert!(!request.headers.contains_key("authorization"));
            assert!(!request.headers.contains_key("cookie"));
            assert!(!request.headers.contains_key("referer"));
            assert!(request.body.is_empty());
        }
    }

    #[tokio::test]
    async fn merged_public_answers_reject_private_virtual_and_empty_results() {
        for (v4, v6, expected) in [
            (
                vec!["1.1.1.1", "127.0.0.1"],
                vec![],
                CheckIssue::NonPublicAddress,
            ),
            (
                vec!["1.1.1.1"],
                vec!["::ffff:198.18.0.1"],
                CheckIssue::VirtualAddress,
            ),
            (
                vec!["198.18.0.1"],
                vec!["2606:4700:4700::1111"],
                CheckIssue::VirtualAddress,
            ),
            (vec!["1.1.1.1"], vec!["::1"], CheckIssue::NonPublicAddress),
            (
                vec!["1.1.1.1"],
                vec!["2002:7f00:1::1"],
                CheckIssue::NonPublicAddress,
            ),
            (
                vec!["1.1.1.1"],
                vec!["2001:2::1"],
                CheckIssue::NonPublicAddress,
            ),
            (
                vec!["1.1.1.1"],
                vec!["3fff::1"],
                CheckIssue::NonPublicAddress,
            ),
            (
                vec!["1.1.1.1"],
                vec!["64:ff9b::7f00:1"],
                CheckIssue::NonPublicAddress,
            ),
            (vec![], vec![], CheckIssue::DnsEmpty),
        ] {
            let server = MockServer::start().await;
            mount_answer(&server, "A", dns_response(answer(1, &v4))).await;
            mount_answer(&server, "AAAA", dns_response(answer(28, &v6))).await;
            assert_eq!(
                resolver(&server).resolve("example.org", 443).await,
                Err(expected)
            );
        }
    }

    #[tokio::test]
    async fn public_dns_failure_in_one_family_cannot_use_the_other_as_fallback() {
        for failure in [
            ResponseTemplate::new(503),
            ResponseTemplate::new(200).set_body_raw("not-json", "application/dns-json"),
            ResponseTemplate::new(200).set_body_json(answer(28, &[])),
        ] {
            let server = MockServer::start().await;
            mount_answer(&server, "A", dns_response(answer(1, &["1.1.1.1"]))).await;
            mount_answer(&server, "AAAA", failure).await;
            assert!(resolver(&server).resolve("example.org", 443).await.is_err());
            assert!(server.received_requests().await.unwrap().len() <= 2);
        }
    }

    #[tokio::test]
    async fn public_dns_redirects_are_never_followed() {
        let server = MockServer::start().await;
        let trap = MockServer::start().await;
        mount_answer(
            &server,
            "A",
            ResponseTemplate::new(302).insert_header("location", format!("{}/trap", trap.uri())),
        )
        .await;
        mount_answer(&server, "AAAA", dns_response(answer(28, &[]))).await;
        assert_eq!(
            resolver(&server).resolve("example.org", 443).await,
            Err(CheckIssue::PublicDnsFailed)
        );
        assert!(trap.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn public_dns_transport_enforces_timeout_and_response_size_limit() {
        let server = MockServer::start().await;
        mount_answer(
            &server,
            "A",
            dns_response(answer(1, &["1.1.1.1"])).set_delay(Duration::from_millis(250)),
        )
        .await;
        let client = Resolver::for_test(
            format!("{}/dns-query", server.uri()),
            Duration::from_millis(30),
        );
        assert_eq!(
            client.query("example.org", 1).await,
            Err(CheckIssue::PublicDnsTimeout)
        );
        server.reset().await;
        mount_answer(
            &server,
            "A",
            ResponseTemplate::new(200)
                .set_body_raw(" ".repeat(MAX_BODY_BYTES + 1), "application/dns-json"),
        )
        .await;
        assert_eq!(
            resolver(&server).query("example.org", 1).await,
            Err(CheckIssue::PublicDnsResponseTooLarge)
        );
    }

    #[tokio::test]
    async fn public_dns_rejects_local_or_invalid_names_before_any_network_request() {
        let server = MockServer::start().await;
        let resolver = resolver(&server);
        for host in [
            "localhost",
            "router.local",
            "host.localhost.",
            "host.internal",
            "home.arpa",
            "host.test",
            "host.invalid",
            "singlelabel",
            "bad..example.org",
            "example.org/path?secret",
        ] {
            assert!(resolver.resolve(host, 443).await.is_err(), "{host}");
        }
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    async fn requests_of(server: &MockServer, kind: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| {
                request
                    .url
                    .query_pairs()
                    .any(|(key, value)| key == "type" && value == kind)
            })
            .count()
    }

    fn cached_layer(server: &MockServer, timeout: Duration, ttl: Duration) -> Arc<CachedResolver> {
        CachedResolver::for_test(
            Resolver::for_test(format!("{}/dns-query", server.uri()), timeout),
            ttl,
        )
    }

    #[tokio::test]
    async fn retry_layer_recovers_when_the_first_attempt_times_out() {
        let server = MockServer::start().await;
        Mock::given(method("GET"))
            .and(path("/dns-query"))
            .and(query_param("name", "example.org"))
            .and(query_param("type", "A"))
            .respond_with(
                dns_response(answer(1, &["1.1.1.1"])).set_delay(Duration::from_millis(500)),
            )
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&server)
            .await;
        mount_answer(&server, "A", dns_response(answer(1, &["1.1.1.1"]))).await;
        mount_answer(&server, "AAAA", dns_response(answer(28, &[]))).await;
        let layer = cached_layer(&server, Duration::from_millis(150), CACHE_TTL);
        assert_eq!(
            layer.resolve("example.org", 443).await,
            Ok(vec!["1.1.1.1:443".parse().unwrap()])
        );
        assert_eq!(requests_of(&server, "A").await, 2);
    }

    #[tokio::test]
    async fn retry_layer_repeats_only_transient_failures() {
        // A provider failure (HTTP 503) is transient: all three attempts run.
        let server = MockServer::start().await;
        mount_answer(&server, "A", ResponseTemplate::new(503)).await;
        mount_answer(&server, "AAAA", dns_response(answer(28, &[]))).await;
        let layer = cached_layer(&server, Duration::from_secs(1), CACHE_TTL);
        assert_eq!(
            layer.resolve("example.org", 443).await,
            Err(CheckIssue::PublicDnsFailed)
        );
        assert_eq!(requests_of(&server, "A").await, MAX_ATTEMPTS);

        // Deterministic results are returned after a single attempt.
        for (v4, v6, expected) in [
            (
                dns_response(answer(1, &["198.18.0.1"])),
                dns_response(answer(28, &[])),
                CheckIssue::VirtualAddress,
            ),
            (
                dns_response(answer(1, &["10.0.0.1"])),
                dns_response(answer(28, &[])),
                CheckIssue::NonPublicAddress,
            ),
            (
                dns_response(answer(1, &[])),
                dns_response(answer(28, &[])),
                CheckIssue::DnsEmpty,
            ),
            (
                ResponseTemplate::new(200).set_body_raw("not-json", "application/dns-json"),
                dns_response(answer(28, &[])),
                CheckIssue::PublicDnsInvalidResponse,
            ),
            (
                ResponseTemplate::new(200)
                    .set_body_raw(" ".repeat(MAX_BODY_BYTES + 1), "application/dns-json"),
                dns_response(answer(28, &[])),
                CheckIssue::PublicDnsResponseTooLarge,
            ),
        ] {
            let server = MockServer::start().await;
            mount_answer(&server, "A", v4).await;
            mount_answer(&server, "AAAA", v6).await;
            let layer = cached_layer(&server, Duration::from_secs(1), CACHE_TTL);
            assert_eq!(
                layer.resolve("example.org", 443).await,
                Err(expected.clone())
            );
            assert_eq!(requests_of(&server, "A").await, 1, "{expected:?}");
            // Failures are never cached: the next call asks again.
            assert_eq!(
                layer.resolve("example.org", 443).await,
                Err(expected.clone())
            );
            assert_eq!(requests_of(&server, "A").await, 2, "{expected:?}");
        }

        // Invalid or local names never reach the network.
        let server = MockServer::start().await;
        let layer = cached_layer(&server, Duration::from_secs(1), CACHE_TTL);
        assert_eq!(
            layer.resolve("router.local", 443).await,
            Err(CheckIssue::NonPublicAddress)
        );
        assert_eq!(
            layer.resolve("bad..example.org", 443).await,
            Err(CheckIssue::InvalidUrl)
        );
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn retry_layer_caches_successes_per_host_and_applies_the_callers_port() {
        let server = MockServer::start().await;
        mount_answer(&server, "A", dns_response(answer(1, &["1.1.1.1"]))).await;
        mount_answer(
            &server,
            "AAAA",
            dns_response(answer(28, &["2606:4700:4700::1111"])),
        )
        .await;
        let layer = cached_layer(&server, Duration::from_secs(1), CACHE_TTL);
        let first = layer.resolve("example.org", 443).await.unwrap();
        assert!(first.iter().all(|address| address.port() == 443));
        let second = layer.resolve("EXAMPLE.ORG.", 8443).await.unwrap();
        assert_eq!(second.len(), 2);
        assert!(second.iter().all(|address| address.port() == 8443));
        assert_eq!(
            first.iter().map(SocketAddr::ip).collect::<Vec<_>>(),
            second.iter().map(SocketAddr::ip).collect::<Vec<_>>()
        );
        assert_eq!(server.received_requests().await.unwrap().len(), 2);
    }

    #[tokio::test]
    async fn concurrent_lookups_for_one_host_share_a_single_query_pair() {
        let server = MockServer::start().await;
        mount_answer(
            &server,
            "A",
            dns_response(answer(1, &["1.1.1.1"])).set_delay(Duration::from_millis(200)),
        )
        .await;
        mount_answer(&server, "AAAA", dns_response(answer(28, &[]))).await;
        let layer = cached_layer(&server, Duration::from_secs(2), CACHE_TTL);
        let results = futures_util::future::join_all(
            (0..5).map(|index| layer.resolve("example.org", 443 + index)),
        )
        .await;
        for (index, result) in results.into_iter().enumerate() {
            let addresses = result.unwrap();
            assert_eq!(addresses.len(), 1);
            assert_eq!(addresses[0].port(), 443 + index as u16);
        }
        assert_eq!(requests_of(&server, "A").await, 1);
        assert_eq!(requests_of(&server, "AAAA").await, 1);
    }

    #[tokio::test]
    async fn cached_answers_expire_and_are_queried_again() {
        let server = MockServer::start().await;
        mount_answer(&server, "A", dns_response(answer(1, &["1.1.1.1"]))).await;
        mount_answer(&server, "AAAA", dns_response(answer(28, &[]))).await;
        let layer = cached_layer(&server, Duration::from_secs(1), Duration::from_millis(50));
        layer.resolve("example.org", 443).await.unwrap();
        layer.resolve("example.org", 443).await.unwrap();
        assert_eq!(requests_of(&server, "A").await, 1);
        tokio::time::sleep(Duration::from_millis(120)).await;
        layer.resolve("example.org", 443).await.unwrap();
        assert_eq!(requests_of(&server, "A").await, 2);
        assert!(lock(&layer.in_flight).is_empty());
    }

    /// The lookup task can die without finishing (its runtime stops, or it
    /// panics). The in-flight entry must go with it; otherwise every later
    /// lookup of that host would be handed the dead lookup's failure.
    #[test]
    fn a_lookup_that_dies_midway_does_not_block_later_lookups_of_that_host() {
        let server_runtime = tokio::runtime::Runtime::new().unwrap();
        let server = server_runtime.block_on(async {
            let server = MockServer::start().await;
            Mock::given(method("GET"))
                .and(path("/dns-query"))
                .and(query_param("name", "example.org"))
                .and(query_param("type", "A"))
                .respond_with(
                    dns_response(answer(1, &["1.1.1.1"])).set_delay(Duration::from_secs(2)),
                )
                .up_to_n_times(1)
                .with_priority(1)
                .mount(&server)
                .await;
            mount_answer(&server, "A", dns_response(answer(1, &["1.1.1.1"]))).await;
            mount_answer(&server, "AAAA", dns_response(answer(28, &[]))).await;
            server
        });
        let layer = cached_layer(&server, Duration::from_secs(5), CACHE_TTL);
        let first = tokio::runtime::Runtime::new().unwrap();
        let cut_off = first.block_on(async {
            tokio::time::timeout(
                Duration::from_millis(300),
                layer.resolve("example.org", 443),
            )
            .await
        });
        assert!(cut_off.is_err(), "the first answer is still on its way");
        assert_eq!(lock(&layer.in_flight).len(), 1);
        // Stopping the runtime drops the lookup task before it can finish.
        drop(first);
        assert!(lock(&layer.in_flight).is_empty());
        let second = tokio::runtime::Runtime::new().unwrap();
        assert_eq!(
            second.block_on(layer.resolve("example.org", 443)),
            Ok(vec!["1.1.1.1:443".parse().unwrap()])
        );
    }

    #[test]
    fn cache_is_bounded_and_drops_expired_entries() {
        let layer = CachedResolver::new(
            Resolver::for_test(
                "http://127.0.0.1:9/dns-query".into(),
                Duration::from_secs(1),
            ),
            CACHE_TTL,
        );
        let ip = vec!["1.1.1.1".parse::<IpAddr>().unwrap()];
        lock(&layer.cache).insert(
            "stale.example.org".into(),
            (Instant::now() - Duration::from_secs(1), ip.clone()),
        );
        for index in 0..MAX_CACHE_ENTRIES + 10 {
            layer.store(&format!("h{index}.example.org"), ip.clone());
        }
        let cache = lock(&layer.cache);
        assert_eq!(cache.len(), MAX_CACHE_ENTRIES);
        assert!(!cache.contains_key("stale.example.org"));
        assert!(cache.contains_key(&format!("h{}.example.org", MAX_CACHE_ENTRIES + 9)));
    }

    /// Manual measurement against the real resolver; never run in CI.
    /// `cargo test live_public_dns_failure_rate -- --ignored --nocapture`
    #[tokio::test]
    #[ignore = "live network measurement"]
    async fn live_public_dns_failure_rate() {
        fn median(mut values: Vec<Duration>) -> Duration {
            values.sort_unstable();
            values.get(values.len() / 2).copied().unwrap_or_default()
        }
        const ROUNDS: usize = 20;
        let mut cold = (0, Vec::new());
        for _ in 0..ROUNDS {
            let layer = Arc::new(CachedResolver::new(Resolver::new().unwrap(), CACHE_TTL));
            let started = Instant::now();
            if layer.resolve("example.com", 443).await.is_ok() {
                cold.0 += 1;
            }
            cold.1.push(started.elapsed());
        }
        // A zero TTL disables the cache so each round really queries, while the
        // resolver (and its HTTPS connection) is shared across rounds.
        let shared = Arc::new(CachedResolver::new(
            Resolver::new().unwrap(),
            Duration::ZERO,
        ));
        let mut warm = (0, Vec::new());
        for _ in 0..ROUNDS {
            let started = Instant::now();
            if shared.resolve("example.com", 443).await.is_ok() {
                warm.0 += 1;
            }
            warm.1.push(started.elapsed());
        }
        println!(
            "cold resolver: {}/{ROUNDS} ok, median {:?}",
            cold.0,
            median(cold.1)
        );
        println!(
            "shared resolver: {}/{ROUNDS} ok, median {:?}",
            warm.0,
            median(warm.1)
        );
    }
}
