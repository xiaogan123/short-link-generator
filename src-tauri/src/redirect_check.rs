//! Anonymous verification of a locally imported short link: one request to
//! the short link (its redirect must match the local configuration), then a
//! check that each target address still opens (see `targets`).
//! This deliberately has no Cloud or credential-store dependency.
use super::*;
use local_check::target::Connect;
use reqwest::{
    header::{HeaderMap, LOCATION},
    StatusCode,
};
use std::sync::atomic::{AtomicBool, Ordering};
use std::{future::Future, sync::OnceLock};
use tokio::sync::Semaphore;

mod targets;

const PROBE_BUDGET: Duration = Duration::from_secs(20);
/// Left for the target addresses after the short link itself, so that one
/// link never takes more than a minute in total.
const TARGETS_BUDGET: Duration = Duration::from_secs(40);
/// Taking the local snapshot is quick; wait this long for another operation
/// to finish before reporting `busy`.
const SNAPSHOT_WAIT: Duration = if cfg!(test) {
    Duration::from_millis(200)
} else {
    Duration::from_secs(10)
};
/// Set by the Worker on the 503 responses it produces itself.
const WORKER_REASON: &str = "x-reason";

#[derive(Debug)]
struct RedirectSnapshot {
    source: url::Url,
    expected: Vec<String>,
    targets: Vec<targets::Target>,
    /// Id and name of the 平台地址 a template link uses.
    pool: Option<(String, String)>,
    /// That 平台地址 has an unfinished sync, so 「继续同步」 is the way out
    /// when its cloud copy is missing, not saving it again.
    pool_sync_pending: bool,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum ResultStatus {
    Passed,
    Failed,
    Unknown,
}

impl ResultStatus {
    fn as_str(self) -> &'static str {
        match self {
            Self::Passed => "passed",
            Self::Failed => "failed",
            Self::Unknown => "unknown",
        }
    }
}

type Outcome = (ResultStatus, &'static str, &'static str);

fn result(
    status: ResultStatus,
    reason: &'static str,
    message: &'static str,
    mode: local_check::DnsMode,
) -> Value {
    report(
        status,
        reason,
        message,
        mode,
        None,
        &[],
        None,
        (status, reason),
    )
}

/// The whole result of one link. Targets carry only their host: the path and
/// query of a configured or returned address never leave the backend.
/// `redirect` is the short-link step's own status and reason, without the
/// targets (`redirectReason` is null when that step passed).
#[allow(clippy::too_many_arguments)]
fn report(
    status: ResultStatus,
    reason: &str,
    message: &str,
    mode: local_check::DnsMode,
    part: Option<&str>,
    targets: &[targets::Checked],
    pool: Option<&(String, String)>,
    redirect: (ResultStatus, &str),
) -> Value {
    let (redirect_status, redirect_reason) = redirect;
    json!({
        "status": status.as_str(),
        "message": message,
        "checkedAt": now(),
        "reason": reason,
        "redirectStatus": redirect_status.as_str(),
        "redirectReason": (redirect_status != ResultStatus::Passed).then_some(redirect_reason),
        "dnsMode": mode.as_str(),
        "part": part,
        "targets": targets.iter().map(targets::Checked::to_json).collect::<Vec<_>>(),
        "poolId": pool.map(|(id, _)| id),
        "poolName": pool.map(|(_, name)| name),
    })
}

/// Combines the short-link result with the target results:
/// a failed short link decides alone; then any failed target (the message of
/// an address visitors are sent to now comes before a backup's); then any
/// unknown part; otherwise everything passed.
fn compose(
    first: (Outcome, local_check::DnsMode),
    checked: &[targets::Checked],
    pool: Option<&(String, String)>,
) -> Value {
    let ((status, reason, message), mode) = first;
    let redirect = (status, reason);
    let failed: Vec<_> = checked
        .iter()
        .filter(|item| item.status == ResultStatus::Failed)
        .collect();
    let unknown = checked
        .iter()
        .find(|item| item.status == ResultStatus::Unknown);
    let (status, part, reason, message) = if status == ResultStatus::Failed {
        (status, Some("redirect"), reason, message.to_string())
    } else if let Some(first_failed) = failed
        .iter()
        .find(|item| item.primary)
        .or_else(|| failed.first())
    {
        let mut message = first_failed.message.clone();
        if failed.len() > 1 {
            message.push_str(&format!("另有 {} 个目标地址也打不开。", failed.len() - 1));
        }
        (
            ResultStatus::Failed,
            Some("target"),
            first_failed.reason,
            message,
        )
    } else if status == ResultStatus::Unknown {
        (status, Some("redirect"), reason, message.to_string())
    } else if let Some(unknown) = unknown {
        (
            ResultStatus::Unknown,
            Some("target"),
            unknown.reason,
            unknown.message.clone(),
        )
    } else {
        (
            ResultStatus::Passed,
            None,
            reason,
            "短链接跳转与本地配置一致，目标地址没有发现打不开的情况".to_string(),
        )
    };
    report(
        status, reason, &message, mode, part, checked, pool, redirect,
    )
}

#[cfg(test)]
fn outcome(value: Outcome, mode: local_check::DnsMode) -> Value {
    result(value.0, value.1, value.2, mode)
}

fn exactly_one<'a, T>(items: impl Iterator<Item = &'a T>) -> Option<&'a T> {
    let mut items = items;
    let value = items.next()?;
    items.next().is_none().then_some(value)
}

fn snapshot(backend: &Backend, domain_id: &str, slug: &str) -> Result<RedirectSnapshot, String> {
    validate_slug(slug)?;
    let domain = exactly_one(backend.db.domains.iter().filter(|d| d.id == domain_id))
        .ok_or("找不到唯一的本地域名，无法检查跳转")?;
    let link = exactly_one(
        backend
            .db
            .links
            .iter()
            .filter(|l| l.domain_id == domain_id && l.slug == slug),
    )
    .ok_or("找不到唯一的本地短链接，无法检查跳转")?;

    // Imported or corrupted local records must not turn this feature into an
    // arbitrary URL probe. DNS validation below additionally blocks private IPs.
    if normalize_host(&domain.host).as_deref() != Ok(domain.host.as_str()) {
        return Err("本地域名无效，无法检查跳转".into());
    }
    validate_prefix(&domain.prefix)?;
    let source = format!("https://{}/{}/{}", domain.host, domain.prefix, slug);
    let source = url::Url::parse(&source).map_err(|_| "本地短链接地址无效".to_string())?;
    if source.scheme() != "https" || source.host_str() != Some(domain.host.as_str()) {
        return Err("本地短链接地址无效".into());
    }

    let (expected, targets, pool) = match (&link.pool_id, &link.code) {
        (None, None) => {
            let mainland = canonical_target(&link.cn_url)?;
            let official = canonical_target(&link.default_url)?;
            let targets = vec![
                targets::Target::new(
                    "manual-cn",
                    targets::Role::Mainland,
                    "中国大陆打开的网址",
                    &mainland,
                ),
                targets::Target::new(
                    "manual-default",
                    targets::Role::Official,
                    "其他地区打开的网址",
                    &official,
                ),
            ];
            (vec![mainland, official], targets, None)
        }
        (Some(pool_id), Some(code)) => {
            if !pools::valid_code(code) {
                return Err("邀请码无效，无法检查跳转".into());
            }
            let pool = exactly_one(backend.db.pools.iter().filter(|p| &p.id == pool_id))
                .ok_or("找不到唯一的平台地址，无法检查跳转")?;
            let mut urls = vec![pools::compose(&pool.official, code)?];
            // Target IDs, parallel to `urls`: candidate IDs are unique within
            // a 平台地址, so two addresses on one host stay apart.
            let mut ids = vec!["official".to_string()];
            for candidate in pool.candidates.iter().filter(|c| c.enabled) {
                urls.push(pools::compose(&model::Template::from(candidate), code)?);
                ids.push(format!("candidate:{}", candidate.id));
            }
            if urls.len() == 1 {
                return Err("平台地址没有已启用的大陆备用地址，无法检查跳转".into());
            }
            let numbered = urls.len() > 2;
            let mut targets = vec![targets::Target::new(
                &ids[0],
                targets::Role::Official,
                "官网链接",
                &urls[0],
            )];
            for (index, url) in urls.iter().enumerate().skip(1) {
                let label = if numbered {
                    format!("大陆访问地址 {index}")
                } else {
                    "大陆访问地址".into()
                };
                // Only the first enabled one is where mainland visitors go
                // now (see `targets` on `primary`).
                let target =
                    targets::Target::new(&ids[index], targets::Role::Mainland, &label, url);
                targets.push(if index == 1 { target } else { target.backup() });
            }
            (urls, targets, Some((pool.id.clone(), pool.name.clone())))
        }
        _ => return Err("短链接的平台地址配置不完整，无法检查跳转".into()),
    };
    let pool_sync_pending = pool.as_ref().is_some_and(|(id, _)| {
        backend
            .db
            .pending_pool_changes
            .iter()
            .any(|p| &p.pool.id == id && !p.deleting)
    });
    Ok(RedirectSnapshot {
        source,
        expected,
        targets,
        pool,
        pool_sync_pending,
    })
}

fn classify(status: StatusCode, location: Option<&str>, expected: &[String]) -> Outcome {
    if status == StatusCode::FOUND {
        return match location {
            None => (
                ResultStatus::Failed,
                "missing_location",
                "短链接返回跳转，但缺少目标地址",
            ),
            Some(actual) if expected.iter().any(|target| target == actual) => (
                ResultStatus::Passed,
                "location_match",
                "首跳地址与本地配置一致",
            ),
            Some(_) => (
                ResultStatus::Failed,
                "location_mismatch",
                "首跳地址与本地配置不一致",
            ),
        };
    }
    if status == StatusCode::NOT_FOUND || status == StatusCode::GONE {
        return (
            ResultStatus::Failed,
            "link_missing",
            "短链接返回不存在或已删除",
        );
    }
    if status == StatusCode::FORBIDDEN || status == StatusCode::TOO_MANY_REQUESTS {
        return (
            ResultStatus::Unknown,
            "access_limited",
            "网站限制了本次检查，暂不能判断跳转",
        );
    }
    if status == StatusCode::UNAUTHORIZED {
        return (
            ResultStatus::Unknown,
            "authentication_required",
            "网站要求身份验证，暂不能判断跳转",
        );
    }
    if status == StatusCode::METHOD_NOT_ALLOWED {
        return (
            ResultStatus::Unknown,
            "method_unsupported",
            "网站不支持本次安全检查方式，暂不能判断跳转",
        );
    }
    if status.is_server_error() {
        return (
            ResultStatus::Unknown,
            "server_unavailable",
            "网站暂时无法完成检查，请稍后重试",
        );
    }
    (
        ResultStatus::Unknown,
        "unexpected_status",
        "网站返回了未明确的响应，暂不能判断跳转",
    )
}

/// `worker_pool_missing` for a 平台地址 whose sync is unfinished: saving it
/// again through 「编辑地址」 is refused or only resumes that sync, so the
/// text points to the button that finishes it.
const POOL_MISSING_WHILE_SYNCING: &str = "这组平台地址在云端缺失，访客现在打不开。它上次的同步还没做完，请点页面上方“……项变更可继续处理”那一栏里的「继续同步」把它做完";

/// A 503 the Worker produced itself: visitors cannot open the link now.
/// Other 5xx (for example a passing Cloudflare hiccup) stay unknown.
fn worker_unavailable(status: StatusCode, headers: &HeaderMap) -> Option<Outcome> {
    if status != StatusCode::SERVICE_UNAVAILABLE {
        return None;
    }
    let mut values = headers.get_all(WORKER_REASON).iter();
    let (Some(value), None) = (values.next(), values.next()) else {
        return None;
    };
    match value.to_str().ok()?.trim() {
        "pool_missing" => Some((
            ResultStatus::Failed,
            "worker_pool_missing",
            "这组平台地址在云端缺失，访客现在打不开。请到「平台地址」页点这组地址的「编辑地址」，不用改内容，直接保存一次，软件会把它重新写到云端",
        )),
        "no_candidate" => Some((
            ResultStatus::Failed,
            "worker_no_candidate",
            "大陆备用地址全部不可用，大陆访客现在打不开。请到「平台地址」页检查备用地址",
        )),
        "internal" => Some((
            ResultStatus::Failed,
            "worker_internal",
            "云端跳转服务出错，访客现在打不开。请稍后再检测一次；一直这样请联系维护的人",
        )),
        _ => None,
    }
}

fn classify_response(status: StatusCode, headers: &HeaderMap, expected: &[String]) -> Outcome {
    if let Some(outcome) = worker_unavailable(status, headers) {
        return outcome;
    }
    if status != StatusCode::FOUND {
        return classify(status, None, expected);
    }
    let mut locations = headers.get_all(LOCATION).iter();
    match (locations.next(), locations.next()) {
        (None, _) => classify(status, None, expected),
        (Some(_), Some(_)) => (
            ResultStatus::Unknown,
            "ambiguous_location",
            "网站返回多个跳转目标，暂不能判断跳转",
        ),
        (Some(location), None) => match location.to_str() {
            Ok(location) => classify(status, Some(location), expected),
            Err(_) => (
                ResultStatus::Failed,
                "invalid_location",
                "网站返回的跳转目标格式无效",
            ),
        },
    }
}

fn issue_outcome(issue: &local_check::CheckIssue) -> Outcome {
    let (reason, _, _) = issue.details();
    (
        ResultStatus::Unknown,
        reason,
        "当前网络未能完成安全检查，暂不能判断跳转",
    )
}

fn probe_semaphore() -> &'static Semaphore {
    static PROBE: OnceLock<Semaphore> = OnceLock::new();
    PROBE.get_or_init(|| Semaphore::new(1))
}

fn build_head_request(
    client: &reqwest::Client,
    source: &url::Url,
) -> Result<reqwest::Request, reqwest::Error> {
    client.head(source.clone()).build()
}

async fn run_probe(
    snapshot: &RedirectSnapshot,
    net: &dyn Connect,
    used_public: &AtomicBool,
) -> (Outcome, local_check::DnsMode) {
    let mut mode = local_check::DnsMode::System;
    let (client, source) = match net.connect(&snapshot.source, mode, PROBE_BUDGET).await {
        Ok(found) => found,
        Err(local_check::CheckIssue::VirtualAddress) => {
            mode = local_check::DnsMode::Public;
            used_public.store(true, Ordering::Relaxed);
            match net.connect(&snapshot.source, mode, PROBE_BUDGET).await {
                Ok(found) => found,
                Err(issue) => return (issue_outcome(&issue), mode),
            }
        }
        Err(issue) => return (issue_outcome(&issue), mode),
    };
    // HEAD is intentional: the Worker excludes it from click statistics.
    // The client has redirects disabled and this code makes exactly one request.
    let request = match build_head_request(&client, &source) {
        Ok(request) => request,
        Err(_) => {
            return (
                (
                    ResultStatus::Unknown,
                    "transport_error",
                    "网络连接未完成，暂不能判断跳转",
                ),
                mode,
            )
        }
    };
    let response = match client.execute(request).await {
        Ok(response) => response,
        Err(error) => {
            let reason = if error.is_timeout() {
                "timeout"
            } else {
                "transport_error"
            };
            return (
                (
                    ResultStatus::Unknown,
                    reason,
                    "网络连接未完成，暂不能判断跳转",
                ),
                mode,
            );
        }
    };
    (
        classify_response(response.status(), response.headers(), &snapshot.expected),
        mode,
    )
}

async fn bounded_result(
    budget: Duration,
    used_public: &AtomicBool,
    probe: impl Future<Output = (Outcome, local_check::DnsMode)>,
) -> (Outcome, local_check::DnsMode) {
    match tokio::time::timeout(budget, probe).await {
        Ok(found) => found,
        Err(_) => (
            (ResultStatus::Unknown, "timeout", "跳转检查超时，请稍后重试"),
            if used_public.load(Ordering::Relaxed) {
                local_check::DnsMode::Public
            } else {
                local_check::DnsMode::System
            },
        ),
    }
}

/// Waits at most `wait` for the backend; `None` when it stayed busy.
async fn snapshot_within(
    state: &AppState,
    domain_id: &str,
    slug: &str,
    wait: Duration,
) -> Result<Option<RedirectSnapshot>, String> {
    match tokio::time::timeout(wait, state.0.lock()).await {
        Ok(backend) => snapshot(&backend, domain_id, slug).map(Some),
        Err(_) => Ok(None),
    }
}

/// `fresh` (sent by a manual patrol and by the confirmation of a failure)
/// asks every target address again instead of using a success from the last
/// ten minutes.
pub(super) async fn check_link_redirect(
    state: &AppState,
    domain_id: &str,
    slug: &str,
    fresh: bool,
) -> Result<Value, String> {
    check_link_redirect_with(
        state,
        domain_id,
        slug,
        &local_check::target::Network,
        targets::shared_cache(),
        fresh,
    )
    .await
}

async fn check_link_redirect_with(
    state: &AppState,
    domain_id: &str,
    slug: &str,
    net: &dyn Connect,
    cache: &targets::Cache,
    fresh: bool,
) -> Result<Value, String> {
    let permit = probe_semaphore().try_acquire();
    let _permit = match permit {
        Ok(permit) => permit,
        Err(_) => {
            return Ok(result(
                ResultStatus::Unknown,
                "busy",
                "已有跳转检查正在进行，请稍后重试",
                local_check::DnsMode::System,
            ))
        }
    };
    let Some(snapshot) = snapshot_within(state, domain_id, slug, SNAPSHOT_WAIT).await? else {
        return Ok(result(
            ResultStatus::Unknown,
            "busy",
            "本地操作正在进行，请稍后重试",
            local_check::DnsMode::System,
        ));
    };
    // The backend mutex is dropped before DNS or transport work begins.
    let used_public = AtomicBool::new(false);
    let mut first = bounded_result(
        PROBE_BUDGET,
        &used_public,
        run_probe(&snapshot, net, &used_public),
    )
    .await;
    if snapshot.pool_sync_pending && first.0 .1 == "worker_pool_missing" {
        first.0 .2 = POOL_MISSING_WHILE_SYNCING;
    }
    // A wrong or missing redirect already decides the result.
    let checked = if first.0 .0 == ResultStatus::Failed {
        Vec::new()
    } else {
        targets::check_all(
            net,
            cache,
            &snapshot.targets,
            snapshot.pool.as_ref().map(|(_, name)| name.as_str()),
            TARGETS_BUDGET,
            fresh,
        )
        .await
    };
    Ok(compose(first, &checked, snapshot.pool.as_ref()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{domain, fixture};

    fn manual_link() -> Link {
        Link {
            domain_id: "domain1".into(),
            slug: "Ab_1".into(),
            cn_url: "https://EXAMPLE.org/Aa?Code=xY".into(),
            default_url: "https://example.org/Bb?code=xy".into(),
            updated: now(),
            pool_id: None,
            code: None,
        }
    }

    #[tokio::test]
    async fn snapshot_uses_only_local_records_and_preserves_target_path_and_query() {
        let (server, mut backend, _guard) = fixture().await;
        backend.db.domains.push(domain());
        backend.db.links.push(manual_link());
        let snapshot = snapshot(&backend, "domain1", "Ab_1").unwrap();
        assert_eq!(snapshot.source.as_str(), "https://example.com/go/Ab_1");
        assert_eq!(
            snapshot.expected,
            [
                "https://example.org/Aa?Code=xY",
                "https://example.org/Bb?code=xy"
            ]
        );
        assert_eq!(
            classify(
                StatusCode::FOUND,
                Some(&snapshot.expected[0]),
                &snapshot.expected
            )
            .0,
            ResultStatus::Passed
        );
        assert_eq!(
            classify(
                StatusCode::FOUND,
                Some("https://example.org/aa?Code=xY"),
                &snapshot.expected
            )
            .1,
            "location_mismatch"
        );
        assert_eq!(
            classify(
                StatusCode::FOUND,
                Some("https://example.org/Aa?Code=xy"),
                &snapshot.expected
            )
            .1,
            "location_mismatch"
        );
        assert!(mock_key_reads().lock().unwrap().is_empty());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn pool_snapshot_excludes_disabled_candidates_and_rejects_ambiguous_records() {
        let (_server, mut backend, _guard) = fixture().await;
        backend.db.domains.push(domain());
        let mut link = manual_link();
        link.pool_id = Some("pool1".into());
        link.code = Some("Code1".into());
        backend.db.links.push(link);
        backend.db.pools.push(Pool {
            id: "pool1".into(),
            name: "Example".into(),
            official: model::Template {
                prefix: "https://example.org/official?code=".into(),
                suffix: "".into(),
            },
            candidates: vec![
                model::PoolCandidate {
                    id: "on".into(),
                    prefix: "https://example.org/on?code=".into(),
                    suffix: "".into(),
                    enabled: true,
                },
                model::PoolCandidate {
                    id: "off".into(),
                    prefix: "https://example.org/off?code=".into(),
                    suffix: "".into(),
                    enabled: false,
                },
            ],
            updated: now(),
            account_ids: vec![],
            sync_status: vec![],
        });
        let found = snapshot(&backend, "domain1", "Ab_1").unwrap();
        assert_eq!(
            found.expected,
            [
                "https://example.org/official?code=Code1",
                "https://example.org/on?code=Code1"
            ]
        );
        backend.db.pools.push(backend.db.pools[0].clone());
        assert!(snapshot(&backend, "domain1", "Ab_1").is_err());
        backend.db.pools.pop();
        backend.db.links.push(backend.db.links[0].clone());
        assert!(snapshot(&backend, "domain1", "Ab_1").is_err());
        backend.db.links.pop();
        backend.db.domains.push(backend.db.domains[0].clone());
        assert!(snapshot(&backend, "domain1", "Ab_1").is_err());
        assert!(mock_key_reads().lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn malformed_source_and_partial_pool_reference_stop_before_transport() {
        let (server, mut backend, _guard) = fixture().await;
        backend.db.domains.push(domain());
        backend.db.links.push(manual_link());
        for host in [
            "127.0.0.1",
            "example.com:443",
            "example.com/path",
            "localhost",
        ] {
            backend.db.domains[0].host = host.into();
            assert!(snapshot(&backend, "domain1", "Ab_1").is_err());
        }
        backend.db.domains[0] = domain();
        backend.db.domains[0].prefix = "../admin".into();
        assert!(snapshot(&backend, "domain1", "Ab_1").is_err());
        backend.db.domains[0] = domain();
        backend.db.links[0].pool_id = Some("pool1".into());
        assert!(snapshot(&backend, "domain1", "Ab_1").is_err());
        assert!(mock_key_reads().lock().unwrap().is_empty());
        assert!(server.received_requests().await.unwrap().is_empty());
    }

    #[test]
    fn head_request_has_no_auth_and_never_requests_a_destination() {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .build()
            .unwrap();
        let source = url::Url::parse("https://example.com/go/Ab_1").unwrap();
        let request = build_head_request(&client, &source).unwrap();
        assert_eq!(request.method(), reqwest::Method::HEAD);
        assert_eq!(request.url(), &source);
        assert!(request
            .headers()
            .get(reqwest::header::AUTHORIZATION)
            .is_none());
        assert!(request.headers().get(reqwest::header::COOKIE).is_none());
        assert!(request.headers().get("X-Selftest-Signature").is_none());
        // The edge behavior tests separately verify HEAD emits no click event.
    }

    #[test]
    fn fixed_outcomes_hide_location_and_classify_uncertainty() {
        let expected = vec!["https://example.org/Aa?Code=xY".into()];
        for code in [
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
            StatusCode::TOO_MANY_REQUESTS,
            StatusCode::METHOD_NOT_ALLOWED,
            StatusCode::OK,
            StatusCode::MOVED_PERMANENTLY,
            StatusCode::SERVICE_UNAVAILABLE,
            StatusCode::INTERNAL_SERVER_ERROR,
        ] {
            assert_eq!(classify(code, None, &expected).0, ResultStatus::Unknown);
        }
        for code in [StatusCode::NOT_FOUND, StatusCode::GONE] {
            assert_eq!(classify(code, None, &expected).0, ResultStatus::Failed);
        }
        assert_eq!(
            classify(StatusCode::FOUND, None, &expected).1,
            "missing_location"
        );
        let value = outcome(
            classify(
                StatusCode::FOUND,
                Some("https://example.org/private?token=secret"),
                &expected,
            ),
            local_check::DnsMode::System,
        );
        assert_eq!(value["reason"], "location_mismatch");
        assert!(!value.to_string().contains("secret"));
        // The five original fields plus where the problem is, the target
        // results (hosts only), the 平台地址 they belong to and the
        // short-link step's own result.
        let mut keys: Vec<_> = value.as_object().unwrap().keys().cloned().collect();
        keys.sort();
        assert_eq!(
            keys,
            [
                "checkedAt",
                "dnsMode",
                "message",
                "part",
                "poolId",
                "poolName",
                "reason",
                "redirectReason",
                "redirectStatus",
                "status",
                "targets"
            ]
        );
        assert_eq!(value["targets"], json!([]));
        assert_eq!(value["redirectStatus"], "failed");
        assert_eq!(value["redirectReason"], "location_mismatch");
        assert_eq!(
            classify(StatusCode::METHOD_NOT_ALLOWED, None, &expected).1,
            "method_unsupported"
        );
        assert_eq!(
            classify(StatusCode::UNAUTHORIZED, None, &expected).1,
            "authentication_required"
        );
    }

    #[test]
    fn duplicate_or_invalid_location_cannot_pass_and_unicode_target_uses_url_serialization() {
        let expected = vec![canonical_target("https://EXAMPLE.org/邀请?Code=甲").unwrap()];
        assert!(expected[0].contains("%E9%82%80"));
        let mut headers = HeaderMap::new();
        headers.append(LOCATION, expected[0].parse().unwrap());
        assert_eq!(
            classify_response(StatusCode::FOUND, &headers, &expected).0,
            ResultStatus::Passed
        );
        headers.append(LOCATION, expected[0].parse().unwrap());
        assert_eq!(
            classify_response(StatusCode::FOUND, &headers, &expected).1,
            "ambiguous_location"
        );
        let mut invalid = HeaderMap::new();
        invalid.append(
            LOCATION,
            reqwest::header::HeaderValue::from_bytes(b"\xff").unwrap(),
        );
        assert_ne!(
            classify_response(StatusCode::FOUND, &invalid, &expected).0,
            ResultStatus::Passed
        );
    }

    #[test]
    fn worker_own_503_is_a_failure_with_its_reason() {
        let expected = vec!["https://example.org/Aa".into()];
        for (header, reason) in [
            ("pool_missing", "worker_pool_missing"),
            ("no_candidate", "worker_no_candidate"),
            ("internal", "worker_internal"),
            (" Internal", ""),
            ("unknown_value", ""),
        ] {
            let mut headers = HeaderMap::new();
            headers.insert("X-Reason", header.parse().unwrap());
            let outcome = classify_response(StatusCode::SERVICE_UNAVAILABLE, &headers, &expected);
            if reason.is_empty() {
                assert_eq!(outcome.0, ResultStatus::Unknown, "{header}");
                assert_eq!(outcome.1, "server_unavailable");
            } else {
                assert_eq!(outcome.0, ResultStatus::Failed, "{header}");
                assert_eq!(outcome.1, reason);
                assert!(outcome.2.contains("访客现在打不开"), "{}", outcome.2);
                // The Worker is called 云端跳转服务 in the app.
                assert!(!outcome.2.contains("转发程序"), "{}", outcome.2);
            }
        }
        let mut headers = HeaderMap::new();
        headers.insert("x-reason", "internal".parse().unwrap());
        let message = classify_response(StatusCode::SERVICE_UNAVAILABLE, &headers, &expected).2;
        assert!(message.starts_with("云端跳转服务出错"), "{message}");
        for reason in ["worker_pool_missing", "worker_no_candidate"] {
            let mut headers = HeaderMap::new();
            headers.insert(
                "x-reason",
                reason.trim_start_matches("worker_").parse().unwrap(),
            );
            let message = classify_response(StatusCode::SERVICE_UNAVAILABLE, &headers, &expected).2;
            assert!(message.contains("「平台地址」页"), "{message}");
        }
        // The platform page has no 继续同步 button; saving the pool again
        // through 「编辑地址」 re-creates the missing cloud copy.
        let mut headers = HeaderMap::new();
        headers.insert("x-reason", "pool_missing".parse().unwrap());
        let message = classify_response(StatusCode::SERVICE_UNAVAILABLE, &headers, &expected).2;
        assert!(message.contains("点这组地址的「编辑地址」"), "{message}");
        assert!(message.contains("直接保存一次"), "{message}");
        assert!(!message.contains("继续同步"), "{message}");
        // The header only counts on a 503, and a 5xx without it stays unknown.
        let mut headers = HeaderMap::new();
        headers.insert("x-reason", "pool_missing".parse().unwrap());
        for status in [StatusCode::INTERNAL_SERVER_ERROR, StatusCode::BAD_GATEWAY] {
            assert_eq!(
                classify_response(status, &headers, &expected).0,
                ResultStatus::Unknown
            );
        }
        let plain = classify_response(
            StatusCode::SERVICE_UNAVAILABLE,
            &HeaderMap::new(),
            &expected,
        );
        assert_eq!(plain.0, ResultStatus::Unknown);
        assert_eq!(plain.1, "server_unavailable");
        // Two different reasons are ambiguous: treated like no header.
        let mut twice = HeaderMap::new();
        twice.append("x-reason", "pool_missing".parse().unwrap());
        twice.append("x-reason", "internal".parse().unwrap());
        assert_eq!(
            classify_response(StatusCode::SERVICE_UNAVAILABLE, &twice, &expected).0,
            ResultStatus::Unknown
        );
    }

    #[tokio::test]
    async fn snapshot_waits_for_a_short_local_operation() {
        let (_server, mut backend, _guard) = fixture().await;
        backend.db.domains.push(domain());
        backend.db.links.push(manual_link());
        let state = AppState(Mutex::new(backend));
        let held = state.0.lock().await;
        let (found, _) = tokio::join!(
            snapshot_within(&state, "domain1", "Ab_1", SNAPSHOT_WAIT),
            async move {
                tokio::time::sleep(Duration::from_millis(20)).await;
                drop(held);
            }
        );
        assert!(found.unwrap().is_some());
        assert!(mock_key_reads().lock().unwrap().is_empty());
    }

    #[tokio::test]
    async fn busy_probe_and_backend_lock_report_busy_without_reading_credentials() {
        let (_server, mut backend, _guard) = fixture().await;
        backend.db.domains.push(domain());
        backend.db.links.push(manual_link());
        let state = AppState(Mutex::new(backend));
        let permit = probe_semaphore().try_acquire().unwrap();
        let busy = check_link_redirect(&state, "domain1", "Ab_1", false)
            .await
            .unwrap();
        assert_eq!(busy["status"], "unknown");
        assert_eq!(busy["reason"], "busy");
        // The short-link step did not run either.
        assert_eq!(busy["redirectStatus"], "unknown");
        assert_eq!(busy["redirectReason"], "busy");
        assert_eq!(busy["targets"], json!([]));
        drop(permit);
        let lock = state.0.lock().await;
        let busy = check_link_redirect(&state, "domain1", "Ab_1", false)
            .await
            .unwrap();
        assert_eq!(busy["reason"], "busy");
        drop(lock);
        assert!(mock_key_reads().lock().unwrap().is_empty());
    }

    use local_check::{target::testing::FakeNet, target::ProbeKind, CheckIssue, DnsMode};
    use wiremock::{
        matchers::{method, path},
        Mock, MockServer, ResponseTemplate,
    };

    fn pool_link_backend(backend: &mut Backend, candidates: &[&str]) {
        backend.db.domains.push(domain());
        let mut link = manual_link();
        link.pool_id = Some("pool1".into());
        link.code = Some("Code1".into());
        backend.db.links.push(link);
        backend.db.pools.push(Pool {
            id: "pool1".into(),
            name: "示例平台".into(),
            official: model::Template {
                prefix: "https://www.example.org/join?code=".into(),
                suffix: "".into(),
            },
            candidates: candidates
                .iter()
                .enumerate()
                .map(|(index, host)| model::PoolCandidate {
                    id: format!("c{index}"),
                    prefix: format!("https://{host}/join?code="),
                    suffix: "".into(),
                    enabled: true,
                })
                .collect(),
            updated: now(),
            account_ids: vec![],
            sync_status: vec![],
        });
    }

    async fn head(server: &MockServer, at: &str, response: ResponseTemplate) {
        Mock::given(method("HEAD"))
            .and(path(at))
            .respond_with(response)
            .mount(server)
            .await;
    }

    async fn get(server: &MockServer, at: &str, response: ResponseTemplate) {
        Mock::given(method("GET"))
            .and(path(at))
            .respond_with(response)
            .mount(server)
            .await;
    }

    /// The short link answers with the expected mainland address.
    async fn short_link_redirects(server: &MockServer) {
        head(
            server,
            "/example.com/go/Ab_1",
            ResponseTemplate::new(302)
                .insert_header("location", "https://mirror.example/join?code=Code1"),
        )
        .await;
    }

    async fn requests_to(server: &MockServer, at: &str) -> usize {
        server
            .received_requests()
            .await
            .unwrap()
            .iter()
            .filter(|request| request.url.path() == at)
            .count()
    }

    async fn run(state: &AppState, net: &FakeNet, cache: &targets::Cache) -> Value {
        run_fresh(state, net, cache, false).await
    }

    async fn run_fresh(
        state: &AppState,
        net: &FakeNet,
        cache: &targets::Cache,
        fresh: bool,
    ) -> Value {
        check_link_redirect_with(state, "domain1", "Ab_1", net, cache, fresh)
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_mainland_address_whose_domain_is_gone_fails_the_link_end_to_end() {
        let (cloud, mut backend, _guard) = fixture().await;
        pool_link_backend(&mut backend, &["mirror.example"]);
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        short_link_redirects(&web).await;
        head(&web, "/www.example.org/join", ResponseTemplate::new(200)).await;
        let net = FakeNet::new(&web.uri());
        net.fail(
            "mirror.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsNoSuchDomain,
        );
        let cache = targets::Cache::new(Duration::from_secs(600));
        let value = run(&state, &net, &cache).await;
        assert_eq!(value["status"], "failed", "{value}");
        assert_eq!(value["part"], "target");
        assert_eq!(value["reason"], "dns_unresolvable");
        assert_eq!(value["poolId"], "pool1");
        assert_eq!(value["poolName"], "示例平台");
        assert_eq!(value["dnsMode"], "system");
        let message = value["message"].as_str().unwrap();
        assert!(message.contains("大陆访问地址 mirror.example"), "{message}");
        assert!(message.contains("解析不出来"), "{message}");
        assert!(message.contains("大陆访客点这条短链会打不开"), "{message}");
        assert!(
            message.contains("请到「平台地址」页给「示例平台」换一个能用的大陆访问地址"),
            "{message}"
        );
        let targets = value["targets"].as_array().unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(
            targets[0],
            json!({"id":"official","role":"official","primary":true,"label":"官网链接","host":"www.example.org","status":"passed",
                "reason":"http_success","message":"官网链接 www.example.org 能正常打开。","dnsMode":"system"})
        );
        assert_eq!(targets[1]["role"], "mainland");
        assert_eq!(targets[1]["primary"], true);
        assert_eq!(targets[1]["host"], "mirror.example");
        assert_eq!(targets[1]["status"], "failed");
        assert_eq!(targets[1]["dnsMode"], "mainland");
        // Hosts only: no path, query or referral code reaches the interface.
        assert!(!value.to_string().contains("Code1"), "{value}");
        assert!(!value.to_string().contains("join"), "{value}");
        // The mainland verdict was final: no other lookup of that host.
        assert_eq!(
            net.calls()
                .iter()
                .filter(|(host, _)| host == "mirror.example")
                .count(),
            1
        );
        assert!(mock_key_reads().lock().unwrap().is_empty());
        assert!(cloud.received_requests().await.unwrap().is_empty());
    }

    /// A missing cloud copy of a 平台地址 says to save it again, unless its
    /// sync is unfinished: then the way out is 「继续同步」.
    #[tokio::test]
    async fn a_missing_pool_with_an_unfinished_sync_points_to_continue_sync() {
        for pending in [false, true] {
            let (_cloud, mut backend, _guard) = fixture().await;
            pool_link_backend(&mut backend, &["mirror.example"]);
            if pending {
                backend
                    .db
                    .pending_pool_changes
                    .push(model::PendingPoolChange {
                        pool: backend.db.pools[0].clone(),
                        previous: None,
                        journal: "同步平台地址 pool1 (p)".into(),
                        deleting: false,
                    });
            }
            let state = AppState(Mutex::new(backend));
            let web = MockServer::start().await;
            head(
                &web,
                "/example.com/go/Ab_1",
                ResponseTemplate::new(503).insert_header("x-reason", "pool_missing"),
            )
            .await;
            let net = FakeNet::new(&web.uri());
            let value = run(&state, &net, &targets::Cache::new(Duration::from_secs(600))).await;
            assert_eq!(value["status"], "failed", "{value}");
            assert_eq!(value["reason"], "worker_pool_missing");
            let message = value["message"].as_str().unwrap();
            if pending {
                assert_eq!(message, POOL_MISSING_WHILE_SYNCING);
                assert!(message.contains("「继续同步」"), "{message}");
                assert!(!message.contains("编辑地址"), "{message}");
            } else {
                assert!(message.contains("点这组地址的「编辑地址」"), "{message}");
            }
        }
    }

    #[tokio::test]
    async fn a_wrong_redirect_decides_alone_and_skips_the_targets() {
        let (_cloud, mut backend, _guard) = fixture().await;
        pool_link_backend(&mut backend, &["mirror.example"]);
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        head(
            &web,
            "/example.com/go/Ab_1",
            ResponseTemplate::new(302).insert_header("location", "https://elsewhere.example/"),
        )
        .await;
        let net = FakeNet::new(&web.uri());
        let value = run(&state, &net, &targets::Cache::new(Duration::from_secs(600))).await;
        assert_eq!(value["status"], "failed");
        assert_eq!(value["part"], "redirect");
        assert_eq!(value["reason"], "location_mismatch");
        assert_eq!(value["redirectStatus"], "failed");
        assert_eq!(value["redirectReason"], "location_mismatch");
        assert_eq!(value["targets"], json!([]));
        assert_eq!(net.calls(), [("example.com".to_string(), DnsMode::System)]);
    }

    #[tokio::test]
    async fn head_404_confirmed_by_get_200_passes_and_passed_targets_are_cached_failures_not() {
        let (_cloud, mut backend, _guard) = fixture().await;
        pool_link_backend(&mut backend, &["mirror.example"]);
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        short_link_redirects(&web).await;
        head(&web, "/www.example.org/join", ResponseTemplate::new(200)).await;
        head(&web, "/mirror.example/join", ResponseTemplate::new(404)).await;
        get(&web, "/mirror.example/join", ResponseTemplate::new(200)).await;
        let net = FakeNet::new(&web.uri());
        let cache = targets::Cache::new(Duration::from_secs(600));
        let value = run(&state, &net, &cache).await;
        assert_eq!(value["status"], "passed", "{value}");
        assert_eq!(value["part"], Value::Null);
        assert_eq!(cache.len(), 2);
        // A second link (here: the same one again) does not ask either target.
        let before = (
            requests_to(&web, "/www.example.org/join").await,
            requests_to(&web, "/mirror.example/join").await,
        );
        assert_eq!(run(&state, &net, &cache).await["status"], "passed");
        assert_eq!(
            (
                requests_to(&web, "/www.example.org/join").await,
                requests_to(&web, "/mirror.example/join").await,
            ),
            before
        );
        assert_eq!(requests_to(&web, "/example.com/go/Ab_1").await, 2);

        // A failing target is asked again every time.
        web.reset().await;
        // Outside mainland China the short link sends visitors to the official site.
        head(
            &web,
            "/example.com/go/Ab_1",
            ResponseTemplate::new(302)
                .insert_header("location", "https://www.example.org/join?code=Code1"),
        )
        .await;
        head(&web, "/www.example.org/join", ResponseTemplate::new(200)).await;
        head(&web, "/mirror2.example/join", ResponseTemplate::new(410)).await;
        get(&web, "/mirror2.example/join", ResponseTemplate::new(410)).await;
        {
            let mut backend = state.0.lock().await;
            backend.db.pools[0].candidates[0].prefix = "https://mirror2.example/join?code=".into();
        }
        let cache = targets::Cache::new(Duration::from_secs(600));
        for round in 1..=2 {
            let value = run(&state, &net, &cache).await;
            assert_eq!(value["status"], "failed", "{value}");
            assert_eq!(value["reason"], "http_missing");
            assert_eq!(value["targets"][1]["status"], "failed");
            // HEAD and the confirming GET, every round.
            assert_eq!(requests_to(&web, "/mirror2.example/join").await, round * 2);
            assert_eq!(requests_to(&web, "/www.example.org/join").await, 1);
        }
        // Only the official address that opened is kept.
        assert_eq!(cache.len(), 1);
    }

    /// `fresh` (manual patrol, confirming a failure) does not use a success
    /// from a moment ago: an address that broke since is found. A fresh
    /// success is still stored, and a fresh failure drops the old success so
    /// the next ordinary round asks again as well.
    #[tokio::test]
    async fn fresh_checks_ask_cached_addresses_again() {
        let (_cloud, mut backend, _guard) = fixture().await;
        pool_link_backend(&mut backend, &["mirror.example"]);
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        short_link_redirects(&web).await;
        head(&web, "/www.example.org/join", ResponseTemplate::new(200)).await;
        Mock::given(method("HEAD"))
            .and(path("/mirror.example/join"))
            .respond_with(ResponseTemplate::new(200))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&web)
            .await;
        head(&web, "/mirror.example/join", ResponseTemplate::new(404)).await;
        get(&web, "/mirror.example/join", ResponseTemplate::new(404)).await;
        let net = FakeNet::new(&web.uri());
        let cache = targets::Cache::new(Duration::from_secs(600));
        assert_eq!(run(&state, &net, &cache).await["status"], "passed");
        assert_eq!(cache.len(), 2);
        // The mirror broke. An ordinary round still uses the cached success.
        assert_eq!(run(&state, &net, &cache).await["status"], "passed");
        assert_eq!(requests_to(&web, "/mirror.example/join").await, 1);
        // A fresh check asks both addresses again and finds it.
        let value = run_fresh(&state, &net, &cache, true).await;
        assert_eq!(value["status"], "failed", "{value}");
        assert_eq!(value["reason"], "http_missing");
        assert_eq!(requests_to(&web, "/mirror.example/join").await, 3);
        assert_eq!(requests_to(&web, "/www.example.org/join").await, 2);
        // The official success was stored again; the mirror's was dropped.
        assert_eq!(cache.len(), 1);
        let value = run(&state, &net, &cache).await;
        assert_eq!(value["status"], "failed", "{value}");
        assert_eq!(requests_to(&web, "/www.example.org/join").await, 2);
        assert_eq!(requests_to(&web, "/mirror.example/join").await, 5);
    }

    /// Only the first enabled mainland address of a 平台地址 is where mainland
    /// visitors go now. A later one that is broken still fails the check, but
    /// its text says it is a backup instead of claiming visitors cannot open
    /// the link.
    #[tokio::test]
    async fn a_broken_backup_address_fails_without_saying_visitors_cannot_open_the_link() {
        let (_cloud, mut backend, _guard) = fixture().await;
        pool_link_backend(&mut backend, &["mirror.example", "spare.example"]);
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        short_link_redirects(&web).await;
        head(&web, "/www.example.org/join", ResponseTemplate::new(200)).await;
        head(&web, "/mirror.example/join", ResponseTemplate::new(200)).await;
        let net = FakeNet::new(&web.uri());
        net.fail(
            "spare.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsNoSuchDomain,
        );
        let value = run(&state, &net, &targets::Cache::new(Duration::from_secs(600))).await;
        assert_eq!(value["status"], "failed", "{value}");
        assert_eq!(value["part"], "target");
        let targets = value["targets"].as_array().unwrap();
        assert_eq!(
            targets
                .iter()
                .map(|t| (
                    t["label"].as_str().unwrap(),
                    t["primary"].as_bool().unwrap()
                ))
                .collect::<Vec<_>>(),
            [
                ("官网链接", true),
                ("大陆访问地址 1", true),
                ("大陆访问地址 2", false)
            ]
        );
        assert_eq!(targets[2]["status"], "failed");
        assert_eq!(
            value["message"],
            "大陆访问地址 2 spare.example 的域名已经解析不出来了。它是排在后面的备用地址，平常大陆访客不会被带到这里；但排在前面的地址出问题时，就换不到它了。请到「平台地址」页给「示例平台」换一个能用的大陆访问地址。"
        );
        assert!(!value["message"].as_str().unwrap().contains("点这条短链会"));
    }

    #[test]
    fn backup_wording_for_each_confirmed_failure_and_primary_first_in_the_summary() {
        let backup = targets::Target::new(
            "candidate:c1",
            targets::Role::Mainland,
            "大陆访问地址 2",
            "https://spare.example/join?code=Code1",
        )
        .backup();
        for kind in [
            ProbeKind::Unresolvable,
            ProbeKind::Missing,
            ProbeKind::ServerError,
        ] {
            let found = targets::verdict(&backup, &kind, DnsMode::System, Some("示例平台"));
            assert_eq!(found.status, ResultStatus::Failed, "{kind:?}");
            assert!(!found.primary);
            assert!(
                found.message.contains("它是排在后面的备用地址"),
                "{}",
                found.message
            );
            assert!(!found.message.contains("点这条短链会"), "{}", found.message);
            assert!(
                found.message.ends_with("换一个能用的大陆访问地址。"),
                "{}",
                found.message
            );
            let primary = targets::verdict(
                &target(targets::Role::Mainland),
                &kind,
                DnsMode::System,
                Some("示例平台"),
            );
            assert!(primary.primary);
            assert!(
                primary.message.contains("大陆访客点这条短链会"),
                "{}",
                primary.message
            );
        }
        // Whatever the order, the summary speaks of the address in use.
        let backup_failed = targets::verdict(
            &backup,
            &ProbeKind::Missing,
            DnsMode::System,
            Some("示例平台"),
        );
        let primary_failed = targets::verdict(
            &target(targets::Role::Mainland),
            &ProbeKind::Unresolvable,
            DnsMode::System,
            Some("示例平台"),
        );
        let first = ((ResultStatus::Passed, "first", "首跳"), DnsMode::System);
        let value = compose(
            first,
            &[backup_failed.clone(), primary_failed.clone()],
            None,
        );
        assert_eq!(value["reason"], primary_failed.reason);
        assert!(value["message"]
            .as_str()
            .unwrap()
            .starts_with(&primary_failed.message));
        assert!(value["message"]
            .as_str()
            .unwrap()
            .ends_with("另有 1 个目标地址也打不开。"));
        let value = compose(first, std::slice::from_ref(&backup_failed), None);
        assert_eq!(value["message"], backup_failed.message);
    }

    #[tokio::test]
    async fn mainland_dns_outage_uses_the_ordinary_lookup_and_official_trouble_is_ignored() {
        let (_cloud, mut backend, _guard) = fixture().await;
        pool_link_backend(&mut backend, &["mirror.example"]);
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        short_link_redirects(&web).await;
        head(&web, "/www.example.org/join", ResponseTemplate::new(403)).await;
        head(&web, "/mirror.example/join", ResponseTemplate::new(200)).await;
        let net = FakeNet::new(&web.uri());
        net.fail(
            "mirror.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsTimeout,
        );
        let value = run(&state, &net, &targets::Cache::new(Duration::from_secs(600))).await;
        assert_eq!(value["status"], "passed", "{value}");
        let targets = value["targets"].as_array().unwrap();
        assert_eq!(targets[0]["status"], "passed");
        assert_eq!(targets[0]["reason"], "official_unconfirmed");
        assert!(targets[0]["message"]
            .as_str()
            .unwrap()
            .contains("不计入结果"));
        assert_eq!(targets[1]["status"], "passed");
        assert_eq!(targets[1]["dnsMode"], "system");
        assert_eq!(
            net.calls()
                .iter()
                .filter(|(host, _)| host == "mirror.example")
                .map(|(_, mode)| *mode)
                .collect::<Vec<_>>(),
            [DnsMode::Mainland, DnsMode::System]
        );
    }

    #[tokio::test]
    async fn manual_links_check_both_addresses_and_point_to_the_link_editor() {
        let (_cloud, mut backend, _guard) = fixture().await;
        backend.db.domains.push(domain());
        backend.db.links.push(manual_link());
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        head(
            &web,
            "/example.com/go/Ab_1",
            ResponseTemplate::new(302).insert_header("location", "https://example.org/Aa?Code=xY"),
        )
        .await;
        head(&web, "/example.org/Aa", ResponseTemplate::new(503)).await;
        get(&web, "/example.org/Aa", ResponseTemplate::new(503)).await;
        head(&web, "/example.org/Bb", ResponseTemplate::new(200)).await;
        let net = FakeNet::new(&web.uri());
        let value = run(&state, &net, &targets::Cache::new(Duration::from_secs(600))).await;
        assert_eq!(value["status"], "failed", "{value}");
        assert_eq!(value["reason"], "http_server_error");
        assert_eq!(value["poolId"], Value::Null);
        assert_eq!(value["targets"][0]["label"], "中国大陆打开的网址");
        assert_eq!(value["targets"][1]["label"], "其他地区打开的网址");
        assert_eq!(value["targets"][0]["primary"], true);
        assert_eq!(value["targets"][1]["primary"], true);
        assert_eq!(value["targets"][0]["id"], "manual-cn");
        assert_eq!(value["targets"][1]["id"], "manual-default");
        assert!(value["message"]
            .as_str()
            .unwrap()
            .contains("大陆访客点这条短链会打不开"));
        assert!(value["message"]
            .as_str()
            .unwrap()
            .contains("请编辑这条短链接"));
    }

    fn target(role: targets::Role) -> targets::Target {
        let id = match role {
            targets::Role::Official => "official",
            targets::Role::Mainland => "candidate:c0",
        };
        targets::Target::new(id, role, "地址", "https://mirror.example/join?code=Code1")
    }

    #[test]
    fn each_cell_of_the_target_table() {
        use targets::Role::{Mainland, Official};
        use ResultStatus::{Failed, Passed, Unknown};
        let other = [
            ProbeKind::Timeout,
            ProbeKind::Transport,
            ProbeKind::Restricted,
            ProbeKind::Challenge,
            ProbeKind::RedirectLimit,
            ProbeKind::RedirectInvalid,
            ProbeKind::RedirectMissing,
            ProbeKind::RedirectUnresolvable,
            ProbeKind::Inconclusive,
            ProbeKind::Issue(CheckIssue::VirtualAddress),
            ProbeKind::Issue(CheckIssue::DnsFailed),
            ProbeKind::Issue(CheckIssue::PublicDnsFailed),
        ];
        let mut cells = vec![
            (ProbeKind::Unresolvable, Failed, Failed),
            (ProbeKind::Missing, Failed, Failed),
            (ProbeKind::ServerError, Failed, Unknown),
            (ProbeKind::Success, Passed, Passed),
        ];
        cells.extend(other.iter().cloned().map(|kind| (kind, Unknown, Passed)));
        for (kind, mainland, official) in cells {
            let found =
                targets::verdict(&target(Mainland), &kind, DnsMode::System, Some("示例平台"));
            assert_eq!(found.status, mainland, "mainland {kind:?}");
            let found =
                targets::verdict(&target(Official), &kind, DnsMode::System, Some("示例平台"));
            assert_eq!(found.status, official, "official {kind:?}");
            assert_eq!(found.host, "mirror.example");
            assert!(!found.message.contains("Code1"));
        }
        for kind in other {
            let found = targets::verdict(&target(Official), &kind, DnsMode::System, None);
            assert_eq!(found.reason, "official_unconfirmed", "{kind:?}");
            let found = targets::verdict(&target(Mainland), &kind, DnsMode::System, None);
            assert_ne!(found.reason, "official_unconfirmed", "{kind:?}");
            assert!(
                found.message.contains("过一会儿会再查"),
                "{}",
                found.message
            );
            assert!(!found.message.contains("（）"), "{kind:?}");
        }
    }

    fn checked(status: ResultStatus) -> targets::Checked {
        let mut found = targets::verdict(
            &target(targets::Role::Mainland),
            &ProbeKind::Success,
            DnsMode::System,
            None,
        );
        found.status = status;
        found.reason = match status {
            ResultStatus::Passed => "http_success",
            ResultStatus::Failed => "dns_unresolvable",
            ResultStatus::Unknown => "request_timeout",
        };
        found.message = found.reason.into();
        found
    }

    #[test]
    fn composition_follows_the_four_rules() {
        use ResultStatus::{Failed, Passed, Unknown};
        let first = |status| ((status, "first", "首跳"), DnsMode::System);
        // 1. A failed redirect decides alone.
        let value = compose(first(Failed), &[checked(Passed)], None);
        assert_eq!(
            (value["status"].as_str(), value["part"].as_str()),
            (Some("failed"), Some("redirect"))
        );
        // 2. Any failed target fails the link, even after an unknown redirect.
        for redirect in [Passed, Unknown] {
            let value = compose(
                first(redirect),
                &[checked(Unknown), checked(Failed), checked(Failed)],
                None,
            );
            assert_eq!(value["status"], "failed");
            assert_eq!(value["part"], "target");
            assert_eq!(value["reason"], "dns_unresolvable");
            assert!(value["message"]
                .as_str()
                .unwrap()
                .ends_with("另有 1 个目标地址也打不开。"));
        }
        // 3. Otherwise any unknown part is unknown.
        let value = compose(first(Unknown), &[checked(Passed)], None);
        assert_eq!(
            (value["status"].as_str(), value["part"].as_str()),
            (Some("unknown"), Some("redirect"))
        );
        let value = compose(first(Passed), &[checked(Passed), checked(Unknown)], None);
        assert_eq!(
            (value["status"].as_str(), value["part"].as_str()),
            (Some("unknown"), Some("target"))
        );
        assert_eq!(value["reason"], "request_timeout");
        // 4. Otherwise passed.
        let pool = ("pool1".to_string(), "示例平台".to_string());
        let value = compose(
            first(Passed),
            &[checked(Passed), checked(Passed)],
            Some(&pool),
        );
        assert_eq!(value["status"], "passed");
        assert_eq!(value["part"], Value::Null);
        assert_eq!(value["poolName"], "示例平台");
    }

    #[tokio::test]
    async fn a_target_still_running_at_the_deadline_is_unknown_not_failed() {
        let web = MockServer::start().await;
        head(
            &web,
            "/mirror.example/join",
            ResponseTemplate::new(404).set_delay(Duration::from_millis(500)),
        )
        .await;
        let net = FakeNet::new(&web.uri());
        let cache = targets::Cache::new(Duration::from_secs(600));
        let found = targets::check_all(
            &net,
            &cache,
            &[target(targets::Role::Mainland)],
            None,
            Duration::from_millis(50),
            false,
        )
        .await;
        assert_eq!(found[0].status, ResultStatus::Unknown);
        assert_eq!(found[0].reason, "request_timeout");
    }

    /// Every checked address comes back with its own stable `id` and status,
    /// also two addresses on one host: the front end tracks failures per
    /// address. Both broken: the summary still speaks of the one in use.
    /// The short-link step's own result is reported apart from the targets.
    #[tokio::test]
    async fn each_target_has_its_own_id_and_status_even_on_one_host() {
        let (_cloud, mut backend, _guard) = fixture().await;
        pool_link_backend(&mut backend, &["mirror.example", "mirror.example"]);
        backend.db.pools[0].candidates[0].prefix = "https://mirror.example/start?code=".into();
        backend.db.pools[0].candidates[1].prefix = "https://mirror.example/other?code=".into();
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        head(
            &web,
            "/example.com/go/Ab_1",
            ResponseTemplate::new(302)
                .insert_header("location", "https://www.example.org/join?code=Code1"),
        )
        .await;
        head(&web, "/www.example.org/join", ResponseTemplate::new(200)).await;
        for at in ["/mirror.example/start", "/mirror.example/other"] {
            head(&web, at, ResponseTemplate::new(404)).await;
            get(&web, at, ResponseTemplate::new(404)).await;
        }
        let net = FakeNet::new(&web.uri());
        let value = run(&state, &net, &targets::Cache::new(Duration::from_secs(600))).await;
        assert_eq!(value["status"], "failed", "{value}");
        assert_eq!(value["redirectStatus"], "passed");
        assert_eq!(value["redirectReason"], Value::Null);
        let targets = value["targets"].as_array().unwrap();
        assert_eq!(
            targets
                .iter()
                .map(|t| (
                    t["id"].as_str().unwrap(),
                    t["host"].as_str().unwrap(),
                    t["status"].as_str().unwrap(),
                    t["primary"].as_bool().unwrap()
                ))
                .collect::<Vec<_>>(),
            [
                ("official", "www.example.org", "passed", true),
                ("candidate:c0", "mirror.example", "failed", true),
                ("candidate:c1", "mirror.example", "failed", false),
            ]
        );
        let message = value["message"].as_str().unwrap();
        assert!(
            message.starts_with(
                "大陆访问地址 1 mirror.example 打开后显示页面不存在，大陆访客点这条短链会"
            ),
            "{message}"
        );
        assert!(
            message.ends_with("另有 1 个目标地址也打不开。"),
            "{message}"
        );
    }

    /// Passed, failed and unknown side by side, each on its own target; an
    /// official address that could not be confirmed is passed with
    /// `official_unconfirmed`. A short-link step that could not be judged is
    /// `redirectStatus: unknown` with its own reason while the targets are
    /// still checked.
    #[tokio::test]
    async fn targets_keep_their_own_status_and_the_redirect_step_is_reported_apart() {
        let (_cloud, mut backend, _guard) = fixture().await;
        pool_link_backend(&mut backend, &["mirror.example", "spare.example"]);
        let state = AppState(Mutex::new(backend));
        let web = MockServer::start().await;
        head(&web, "/example.com/go/Ab_1", ResponseTemplate::new(500)).await;
        head(&web, "/www.example.org/join", ResponseTemplate::new(403)).await;
        head(&web, "/mirror.example/join", ResponseTemplate::new(200)).await;
        let net = FakeNet::new(&web.uri());
        net.fail(
            "spare.example",
            DnsMode::Mainland,
            CheckIssue::PublicDnsTimeout,
        );
        net.fail("spare.example", DnsMode::System, CheckIssue::DnsFailed);
        let value = run(&state, &net, &targets::Cache::new(Duration::from_secs(600))).await;
        assert_eq!(value["status"], "unknown", "{value}");
        assert_eq!(value["part"], "redirect");
        assert_eq!(value["redirectStatus"], "unknown");
        assert_eq!(value["redirectReason"], "server_unavailable");
        let targets = value["targets"].as_array().unwrap();
        assert_eq!(
            targets
                .iter()
                .map(|t| (
                    t["id"].as_str().unwrap(),
                    t["status"].as_str().unwrap(),
                    t["reason"].as_str().unwrap()
                ))
                .collect::<Vec<_>>()[..2],
            [
                ("official", "passed", "official_unconfirmed"),
                ("candidate:c0", "passed", "http_success"),
            ]
        );
        assert_eq!(targets.len(), 3);
        assert_eq!(targets[2]["id"], "candidate:c1");
        assert_eq!(targets[2]["status"], "unknown");
    }

    /// A `fresh` check cut off by the overall budget is unknown and, like a
    /// failure, drops the older success: the next ordinary check asks again
    /// instead of reporting the address as fine.
    #[tokio::test]
    async fn a_fresh_check_cut_off_by_the_budget_drops_the_cached_success() {
        let web = MockServer::start().await;
        Mock::given(method("HEAD"))
            .and(path("/mirror.example/join"))
            .respond_with(ResponseTemplate::new(200))
            .up_to_n_times(1)
            .with_priority(1)
            .mount(&web)
            .await;
        head(
            &web,
            "/mirror.example/join",
            ResponseTemplate::new(200).set_delay(Duration::from_millis(500)),
        )
        .await;
        let net = FakeNet::new(&web.uri());
        let cache = targets::Cache::new(Duration::from_secs(600));
        let only = [target(targets::Role::Mainland)];
        let check = |fresh, budget| targets::check_all(&net, &cache, &only, None, budget, fresh);
        assert_eq!(
            check(false, Duration::from_secs(5)).await[0].status,
            ResultStatus::Passed
        );
        assert_eq!(cache.len(), 1);
        let found = check(true, Duration::from_millis(50)).await;
        assert_eq!(found[0].status, ResultStatus::Unknown);
        assert_eq!(cache.len(), 0);
        // The ordinary check that follows asks the address again.
        let found = check(false, Duration::from_millis(50)).await;
        assert_eq!(found[0].status, ResultStatus::Unknown);
        assert_eq!(requests_to(&web, "/mirror.example/join").await, 3);
    }

    #[test]
    fn pool_targets_name_each_role_and_number_several_candidates() {
        let link = Link {
            pool_id: Some("pool1".into()),
            code: Some("Code1".into()),
            ..manual_link()
        };
        let runtime = tokio::runtime::Runtime::new().unwrap();
        runtime.block_on(async {
            let (_cloud, mut backend, _guard) = fixture().await;
            pool_link_backend(&mut backend, &["one.example", "two.example"]);
            backend.db.links[0] = link;
            let found = snapshot(&backend, "domain1", "Ab_1").unwrap();
            let labels: Vec<_> = found
                .targets
                .iter()
                .map(|item| (item.role, item.label.as_str()))
                .collect();
            assert_eq!(
                labels,
                [
                    (targets::Role::Official, "官网链接"),
                    (targets::Role::Mainland, "大陆访问地址 1"),
                    (targets::Role::Mainland, "大陆访问地址 2"),
                ]
            );
            assert_eq!(
                found
                    .targets
                    .iter()
                    .map(|item| item.url.clone())
                    .collect::<Vec<_>>(),
                found.expected
            );
            assert_eq!(found.pool, Some(("pool1".into(), "示例平台".into())));
        });
    }

    #[tokio::test]
    async fn timeout_is_unknown_and_reports_the_dns_mode_reached() {
        let used_public = AtomicBool::new(true);
        let never = std::future::pending::<(Outcome, local_check::DnsMode)>();
        let (found, mode) = bounded_result(Duration::from_millis(1), &used_public, never).await;
        let value = outcome(found, mode);
        assert_eq!(value["status"], "unknown");
        assert_eq!(value["reason"], "timeout");
        assert_eq!(value["dnsMode"], "public");
    }
}
