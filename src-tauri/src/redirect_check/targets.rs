//! The target-address part of the automatic patrol: does each address the
//! short link sends visitors to still open? Same probe as the manual 检测
//! (`local_check::target`), judged per role:
//!
//! | result                          | 大陆访问地址 | 官网链接 |
//! |---------------------------------|------------|---------|
//! | domain does not resolve         | failed     | failed  |
//! | 404 / 410                       | failed     | failed  |
//! | 5xx                             | failed     | unknown |
//! | 2xx                             | passed     | passed  |
//! | anything else                   | unknown    | ignored |
//!
//! Official sites are often unreachable from mainland networks; counting
//! that would mark every link and the patrol would stop being read.
//!
//! `primary` marks the address visitors are sent to now: the official link,
//! a manual link's mainland address, and the first enabled mainland address
//! of a 平台地址 (without fresh health records the cloud redirect service
//! uses only that one). A later enabled address is a backup: still checked
//! and still `failed` when broken, but its text does not say visitors cannot
//! open the link.
use super::ResultStatus;
use crate::local_check::{
    target::{self, Connect, ProbeKind, Resolution},
    CheckIssue, DnsMode,
};
use futures_util::{future::BoxFuture, StreamExt};
use serde_json::{json, Value};
use std::{
    collections::HashMap,
    sync::{Mutex, OnceLock},
    time::{Duration, Instant},
};

/// One target, so a slow site cannot use up the whole link's budget.
const TARGET_BUDGET: Duration = Duration::from_secs(15);
const CONCURRENT_TARGETS: usize = 3;
const CACHE_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_CACHE_ENTRIES: usize = 512;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Role {
    Mainland,
    Official,
}

impl Role {
    fn as_str(self) -> &'static str {
        match self {
            Self::Mainland => "mainland",
            Self::Official => "official",
        }
    }
    fn visitors(self) -> &'static str {
        match self {
            Self::Mainland => "大陆访客",
            Self::Official => "中国大陆以外的访客",
        }
    }
    /// Part of the cache key: the same URL is resolved differently per role.
    fn resolution_key(self) -> &'static str {
        match self {
            Self::Mainland => "mainland-first",
            Self::Official => "auto",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Target {
    /// Stable within one link: `official`, `candidate:<candidate id>`,
    /// `manual-cn` or `manual-default`.
    pub id: String,
    pub role: Role,
    pub label: String,
    pub url: String,
    pub primary: bool,
}

impl Target {
    pub(super) fn new(id: &str, role: Role, label: &str, url: &str) -> Self {
        Self {
            id: id.into(),
            role,
            label: label.into(),
            url: url.into(),
            primary: true,
        }
    }
    /// A later enabled mainland address of a 平台地址: visitors are not sent
    /// there while the first one works.
    pub(super) fn backup(mut self) -> Self {
        self.primary = false;
        self
    }
    fn cache_key(&self) -> CacheKey {
        (self.role.resolution_key(), self.url.clone())
    }
    fn host(&self) -> String {
        url::Url::parse(&self.url)
            .ok()
            .and_then(|url| url.host_str().map(str::to_owned))
            .unwrap_or_default()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct Checked {
    pub id: String,
    pub role: Role,
    pub primary: bool,
    pub label: String,
    pub host: String,
    pub status: ResultStatus,
    pub reason: &'static str,
    pub message: String,
    pub mode: DnsMode,
}

impl Checked {
    pub(super) fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "role": self.role.as_str(),
            "primary": self.primary,
            "label": self.label,
            "host": self.host,
            "status": self.status.as_str(),
            "reason": self.reason,
            "message": self.message,
            "dnsMode": self.mode.as_str(),
        })
    }
}

/// Successful target results only, for ten minutes: one patrol round asks a
/// shared address once. Failures and unknowns are never kept, so the
/// confirmation a minute later is a real request.
type CacheKey = (&'static str, String);
type CacheEntries = HashMap<CacheKey, (Instant, DnsMode)>;

pub(super) struct Cache {
    entries: Mutex<CacheEntries>,
    ttl: Duration,
}

impl Cache {
    pub(super) fn new(ttl: Duration) -> Self {
        Self {
            entries: Mutex::new(HashMap::new()),
            ttl,
        }
    }
    fn lock(&self) -> std::sync::MutexGuard<'_, CacheEntries> {
        self.entries
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }
    fn get(&self, key: &CacheKey) -> Option<DnsMode> {
        let mut entries = self.lock();
        match entries.get(key) {
            Some((expires, mode)) if *expires > Instant::now() => Some(*mode),
            Some(_) => {
                entries.remove(key);
                None
            }
            None => None,
        }
    }
    fn forget(&self, key: &CacheKey) {
        self.lock().remove(key);
    }
    fn store(&self, key: CacheKey, mode: DnsMode) {
        let now = Instant::now();
        let mut entries = self.lock();
        entries.retain(|_, (expires, _)| *expires > now);
        if entries.len() >= MAX_CACHE_ENTRIES {
            if let Some(oldest) = entries
                .iter()
                .min_by_key(|(_, (expires, _))| *expires)
                .map(|(key, _)| key.clone())
            {
                entries.remove(&oldest);
            }
        }
        entries.insert(key, (now + self.ttl, mode));
    }
    #[cfg(test)]
    pub(super) fn len(&self) -> usize {
        self.lock().len()
    }
}

pub(super) fn shared_cache() -> &'static Cache {
    static CACHE: OnceLock<Cache> = OnceLock::new();
    CACHE.get_or_init(|| Cache::new(CACHE_TTL))
}

/// A few words on why a target could not be confirmed.
fn why_unconfirmed(kind: &ProbeKind) -> &'static str {
    match kind {
        ProbeKind::Issue(CheckIssue::VirtualAddress) => "这台电脑的代理或 VPN 影响了查询",
        ProbeKind::Issue(CheckIssue::DnsTimeout | CheckIssue::DnsFailed | CheckIssue::DnsEmpty) => {
            "这台电脑查不到它的地址"
        }
        ProbeKind::Issue(
            CheckIssue::PublicDnsTimeout
            | CheckIssue::PublicDnsFailed
            | CheckIssue::PublicDnsInvalidResponse
            | CheckIssue::PublicDnsResponseTooLarge
            | CheckIssue::PublicDnsNoSuchDomain,
        ) => "公共 DNS 暂时查不到",
        ProbeKind::Issue(CheckIssue::NonPublicAddress) => "域名指向的不是公开网站地址",
        ProbeKind::Issue(CheckIssue::InvalidUrl) => "地址格式不支持检查",
        ProbeKind::Issue(CheckIssue::ClientInitialization) => "检查没能开始",
        ProbeKind::Restricted => "网站限制了自动检查",
        ProbeKind::Challenge => "网站要求先通过验证",
        ProbeKind::RedirectLimit => "连续跳转次数太多",
        ProbeKind::RedirectMissing | ProbeKind::RedirectInvalid => "网站给的跳转地址有问题",
        ProbeKind::RedirectUnresolvable => "跳转到的下一个网址解析不出来",
        ProbeKind::Inconclusive => "从网站的回应看不出页面是否正常",
        ProbeKind::Timeout => "连接超时",
        ProbeKind::Transport => "没连上",
        ProbeKind::Success
        | ProbeKind::Missing
        | ProbeKind::ServerError
        | ProbeKind::Unresolvable => "",
    }
}

pub(super) fn verdict(
    target: &Target,
    kind: &ProbeKind,
    mode: DnsMode,
    pool_name: Option<&str>,
) -> Checked {
    let host = target.host();
    let name = format!("{} {host}", target.label);
    let who = target.role.visitors();
    let fix = match (target.role, pool_name) {
        (Role::Mainland, Some(pool)) => {
            format!("请到「平台地址」页给「{pool}」换一个能用的大陆访问地址。")
        }
        (Role::Official, Some(pool)) => format!("请到「平台地址」页检查「{pool}」的官网链接。"),
        (_, None) => "请编辑这条短链接，换一个能用的网址。".into(),
    };
    // What a confirmed failure means for visitors: for a backup address,
    // nothing now, but there is one address fewer to switch to.
    let effect = |now: &str| {
        if target.primary {
            format!("，{who}点这条短链会{now}。")
        } else {
            "。它是排在后面的备用地址，平常大陆访客不会被带到这里；但排在前面的地址出问题时，就换不到它了。".to_string()
        }
    };
    let mut reason = target::reason(kind);
    let (status, message) = match (kind, target.role) {
        (ProbeKind::Success, _) => (ResultStatus::Passed, format!("{name} 能正常打开。")),
        (ProbeKind::Unresolvable, _) => (
            ResultStatus::Failed,
            format!("{name} 的域名已经解析不出来了{}{fix}", effect("打不开")),
        ),
        (ProbeKind::Missing, _) => (
            ResultStatus::Failed,
            format!(
                "{name} 打开后显示页面不存在{}{fix}",
                effect("看到出错的页面")
            ),
        ),
        (ProbeKind::ServerError, Role::Mainland) => (
            ResultStatus::Failed,
            format!("{name} 的网站服务器报错{}{fix}", effect("打不开")),
        ),
        (ProbeKind::ServerError, Role::Official) => (
            ResultStatus::Unknown,
            format!("{name} 的网站服务器报错，可能只是暂时的，过一会儿会再查。"),
        ),
        (other, Role::Mainland) => (
            ResultStatus::Unknown,
            format!(
                "{name} 这次没能确认能不能打开（{}），过一会儿会再查。",
                why_unconfirmed(other)
            ),
        ),
        (other, Role::Official) => {
            reason = "official_unconfirmed";
            (
                ResultStatus::Passed,
                format!(
                    "{name} 这次没能确认能不能打开（{}）。在中国大陆的网络里官网常常连不上，这一项不计入结果。",
                    why_unconfirmed(other)
                ),
            )
        }
    };
    Checked {
        id: target.id.clone(),
        role: target.role,
        primary: target.primary,
        label: target.label.clone(),
        host,
        status,
        reason,
        message,
        mode,
    }
}

/// `fresh` (a manual patrol or the confirmation of a failure) asks the
/// address even when it opened a moment ago; a success still goes into the
/// cache for later ordinary rounds, and any other answer drops an older
/// success, so those rounds ask again too.
async fn check_one(
    net: &dyn Connect,
    cache: &Cache,
    target: &Target,
    pool_name: Option<&str>,
    fresh: bool,
) -> Checked {
    let key = target.cache_key();
    if !fresh {
        if let Some(mode) = cache.get(&key) {
            return verdict(target, &ProbeKind::Success, mode, pool_name);
        }
    }
    let probe = tokio::time::timeout(
        TARGET_BUDGET,
        target::probe(
            net,
            &target.url,
            target.role == Role::Mainland,
            Resolution::Auto,
        ),
    )
    .await;
    let (kind, mode) = match probe {
        Ok(probe) => (probe.kind, probe.mode),
        Err(_) => (ProbeKind::Timeout, DnsMode::System),
    };
    if kind == ProbeKind::Success {
        cache.store(key, mode);
    } else {
        cache.forget(&key);
    }
    verdict(target, &kind, mode, pool_name)
}

/// Checks every target within `budget`; one still running then is unknown
/// and drops its cached success. `fresh` skips cached successes (see
/// `check_one`).
pub(super) async fn check_all(
    net: &dyn Connect,
    cache: &Cache,
    targets: &[Target],
    pool_name: Option<&str>,
    budget: Duration,
    fresh: bool,
) -> Vec<Checked> {
    let deadline = tokio::time::Instant::now() + budget;
    // Boxed up front: a lazily mapping closure here would make the command's
    // future fail the `Send` bound Tauri requires.
    let checks: Vec<BoxFuture<'_, (usize, Checked)>> = targets
        .iter()
        .enumerate()
        .map(|(index, target)| {
            Box::pin(async move { (index, check_one(net, cache, target, pool_name, fresh).await) })
                as BoxFuture<'_, (usize, Checked)>
        })
        .collect();
    let mut stream = futures_util::stream::iter(checks).buffer_unordered(CONCURRENT_TARGETS);
    let mut slots: Vec<Option<Checked>> = vec![None; targets.len()];
    while let Ok(Some((index, checked))) = tokio::time::timeout_at(deadline, stream.next()).await {
        slots[index] = Some(checked);
    }
    slots
        .into_iter()
        .zip(targets)
        .map(|(slot, target)| {
            slot.unwrap_or_else(|| {
                // Not answered in time (possibly a `fresh` request cut off):
                // like any other non-success it drops an older success, so a
                // later ordinary check asks again instead of reusing it.
                cache.forget(&target.cache_key());
                verdict(target, &ProbeKind::Timeout, DnsMode::System, pool_name)
            })
        })
        .collect()
}
