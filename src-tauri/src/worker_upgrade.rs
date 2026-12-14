use super::*;
use serde_json::Map;

fn empty_default(value: &Value) -> bool {
    value.is_null()
        || value == false
        || value == 0
        || value == ""
        || value.as_array().is_some_and(Vec::is_empty)
        || value.as_object().is_some_and(Map::is_empty)
}

fn unsupported_annotation_fields(value: &Value) -> Vec<&'static str> {
    if value.is_null() {
        return vec![];
    }
    let Some(annotations) = value.as_object() else {
        return vec!["annotations"];
    };
    annotations
        .iter()
        .filter_map(|(key, value)| match key.as_str() {
            // Cloudflare documents this as server-set, read-only provenance.
            // Validate its shape, but never journal or upload its value.
            "workers/triggered_by" if value.as_str().is_some_and(|s| s.len() <= 1024) => None,
            "workers/triggered_by" => Some("annotations.workers/triggered_by"),
            "workers/message" | "workers/tag" if value == "" => None,
            "workers/message" => Some("annotations.workers/message"),
            "workers/tag" => Some("annotations.workers/tag"),
            _ => Some("annotations.未识别字段"),
        })
        .collect()
}

/// Normalize only safe settings. Values of secret bindings are never accepted,
/// copied into a journal, or included in upload metadata.
pub(super) fn normalized_settings(raw: &Value, namespace: &str) -> Result<Value, String> {
    let object = raw.as_object().ok_or("Worker 设置格式无效")?;
    let mut unsupported = Vec::new();
    for (key, value) in object {
        if key == "annotations" {
            unsupported.extend(unsupported_annotation_fields(value));
            continue;
        }
        let safe = match key.as_str() {
            "bindings" | "compatibility_date" | "compatibility_flags" | "main_module" => true,
            "created_on" | "modified_on" | "etag" | "id" | "last_deployed_from" | "has_modules"
            | "handlers" => true,
            "usage_model" => value.is_null() || value == "standard",
            "placement" => empty_default(value) || value == &json!({"mode":"off"}),
            "observability" => {
                empty_default(value)
                    || value == &json!({"enabled":false})
                    || value == &json!({"enabled":false,"head_sampling_rate":1})
            }
            _ => empty_default(value),
        };
        if !safe {
            // Error text contains only fixed public protocol names. Unknown
            // keys and all setting values may contain user data, so never echo
            // either while diagnosing a failed preflight.
            let field = match key.as_str() {
                "cache_options" => "cache_options",
                "observability" => "observability",
                "placement" => "placement",
                "usage_model" => "usage_model",
                "limits" => "limits",
                "assets" => "assets",
                "migration_tag" => "migration_tag",
                "migrations" => "migrations",
                "exports" => "exports",
                "exports_reconciliation" => "exports_reconciliation",
                "tags" => "tags",
                "tail_consumers" => "tail_consumers",
                "logpush" => "logpush",
                "cpu_ms" => "cpu_ms",
                _ => "未识别字段",
            };
            unsupported.push(field);
        }
    }
    unsupported.sort_unstable();
    unsupported.dedup();
    unsupported.truncate(16);
    if !unsupported.is_empty() {
        return Err(format!(
            "Worker 含有本版本不能安全保留的非默认设置（设置字段：{}），停止升级",
            unsupported.join("、")
        ));
    }
    let date = raw["compatibility_date"]
        .as_str()
        .ok_or("Worker 缺少兼容日期，停止升级")?;
    if chrono::NaiveDate::parse_from_str(date, "%Y-%m-%d").is_err() {
        return Err("Worker 兼容日期无效".into());
    }
    if raw.get("main_module").is_some_and(|v| v != "worker.mjs") {
        return Err("Worker 主模块不是预期的 worker.mjs，停止升级".into());
    }
    let mut flags = match raw.get("compatibility_flags") {
        None | Some(Value::Null) => vec![],
        Some(Value::Array(items)) => items
            .iter()
            .map(|v| {
                let flag = v.as_str().ok_or("Worker 兼容标记无效")?;
                if flag.is_empty()
                    || flag.len() > 128
                    || !flag.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
                {
                    return Err("Worker 兼容标记无效");
                }
                Ok(flag.to_owned())
            })
            .collect::<Result<Vec<_>, _>>()?,
        _ => return Err("Worker 兼容标记无效".into()),
    };
    flags.sort();
    if flags.windows(2).any(|v| v[0] == v[1]) {
        return Err("Worker 兼容标记重复".into());
    }
    let bindings = raw["bindings"].as_array().ok_or("Worker 绑定格式无效")?;
    let mut names = HashSet::new();
    let mut normalized = Vec::new();
    for binding in bindings {
        let b = binding.as_object().ok_or("Worker 绑定格式无效")?;
        let name = binding["name"].as_str().ok_or("Worker 绑定名称无效")?;
        if !names.insert(name) {
            return Err("Worker 绑定重复".into());
        }
        match (name, binding["type"].as_str()) {
            ("LINKS", Some("kv_namespace"))
                if binding["namespace_id"] == namespace
                    && b.keys()
                        .all(|k| ["type", "name", "namespace_id"].contains(&k.as_str())) =>
            {
                normalized
                    .push(json!({"name":"LINKS","type":"kv_namespace","namespace_id":namespace}));
            }
            ("SELFTEST_KEY" | "PROBE_KEY", Some("secret_text"))
                if b.keys().all(|k| ["type", "name"].contains(&k.as_str())) =>
            {
                normalized.push(json!({"name":name,"type":"secret_text"}));
            }
            ("CLICK_EVENTS", Some("analytics_engine"))
                if click_stats::valid_binding(binding, namespace) =>
            {
                normalized.push(binding.clone());
            }
            (traffic_guard::LIMITER | traffic_guard::DISABLED, _) => {
                normalized.push(
                    traffic_guard::normalize(binding, namespace)
                        .ok_or("Worker 防刷绑定无法安全保留，停止升级")?,
                );
            }
            _ => return Err("Worker 绑定无法安全保留，停止升级".into()),
        }
    }
    if !names.contains("LINKS") {
        return Err("Worker 缺少预期 LINKS 绑定".into());
    }
    normalized.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
    Ok(
        json!({"main_module":"worker.mjs","compatibility_date":date,"compatibility_flags":flags,"bindings":normalized}),
    )
}

fn normalized_schedules(raw: &Value) -> Result<Value, String> {
    let schedules = raw["result"]["schedules"]
        .as_array()
        .ok_or("Worker 计划任务列表无效")?;
    let mut crons = Vec::new();
    for item in schedules {
        let cron = item["cron"].as_str().ok_or("Worker 计划任务格式无效")?;
        if cron.is_empty()
            || cron.len() > 128
            || !cron.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
        {
            return Err("Worker 计划任务格式无效".into());
        }
        if item.as_object().is_none_or(|o| {
            o.keys()
                .any(|k| !["cron", "created_on", "modified_on"].contains(&k.as_str()))
        }) {
            return Err("Worker 计划任务含有未知配置，停止升级".into());
        }
        crons.push(cron.to_owned());
    }
    crons.sort();
    if crons.windows(2).any(|v| v[0] == v[1]) {
        return Err("Worker 计划任务重复".into());
    }
    Ok(json!(crons))
}

fn validated_manifest(raw: &str, account_id: &str, resources: &Resources) -> Result<Value, String> {
    let value: Value = serde_json::from_str(raw).map_err(|_| "云端资源清单损坏")?;
    if value.as_object().is_none_or(|o| {
        o.len() != 5
            || o.keys().any(|k| {
                !["schema", "accountId", "script", "namespace", "sourceHash"].contains(&k.as_str())
            })
    }) || value["schema"] != SCHEMA
        || value["accountId"] != account_id
        || value["script"] != resources.script
        || value["namespace"] != resources.namespace
        || value["sourceHash"]
            .as_str()
            .is_none_or(|h| h.len() != 64 || !h.bytes().all(|b| b.is_ascii_hexdigit()))
    {
        return Err("云端资源清单归属或字段无效，停止升级".into());
    }
    Ok(value)
}

impl Backend {
    pub(super) fn require_no_worker_upgrade(&self, account_id: &str) -> Result<(), String> {
        if self
            .db
            .pending_worker_upgrades
            .iter()
            .any(|p| p.account_id == account_id)
        {
            let label = self
                .db
                .accounts
                .iter()
                .find(|a| a.id == account_id)
                .map_or(account_id, |a| a.label.as_str());
            Err(format!(
                "账户「{label}」：此账户的云端跳转服务升级尚未核对，请先用页面上方“……项变更可继续处理”那一栏里的「继续核对升级」按钮处理；云端未确认前不会执行其他变更"
            ))
        } else {
            Ok(())
        }
    }

    pub(super) fn resolve_link_name(
        &self,
        domain_id: &str,
        slug: &str,
        create_only: bool,
    ) -> Result<(String, bool), String> {
        validate_slug(slug)?;
        let exact = self
            .db
            .links
            .iter()
            .any(|l| l.domain_id == domain_id && l.slug == slug);
        if create_only && exact
            || !exact
                && self
                    .db
                    .links
                    .iter()
                    .any(|l| l.domain_id == domain_id && l.slug.eq_ignore_ascii_case(slug))
        {
            return Err(
                "此域名下已存在同名链接（大小写视为同名），请换一个名称；已有链接未修改".into(),
            );
        }
        Ok((
            if exact {
                slug.to_owned()
            } else {
                slug.to_ascii_lowercase()
            },
            exact,
        ))
    }

    fn require_upgrade_start(&self, account_id: &str) -> Result<(), String> {
        self.require_credentials(account_id)?;
        self.require_no_worker_upgrade(account_id)?;
        // A fresh upgrade must not overlap an unfinished operation that may
        // still change this account's cloud. A record tied to other accounts
        // only does not block it; a record that cannot be tied to accounts
        // (unknown or old wording among them) blocks every account.
        let label = |id: &str| {
            self.db
                .accounts
                .iter()
                .find(|a| a.id == id)
                .map_or_else(|| id.to_owned(), |a| format!("「{}」", a.label))
        };
        let concerns = |accounts: Option<Vec<String>>| {
            accounts.is_none_or(|ids| ids.iter().any(|id| id == account_id))
        };
        let blocking: Vec<&String> = self
            .db
            .pending_operations
            .iter()
            .filter(|entry| concerns(self.db.record_accounts(entry)))
            .collect();
        if let Some(first) = blocking.first().copied() {
            let count = blocking.len();
            // A record with its own entry cannot be cleared by hand.
            return Err(match self.db.dedicated_recovery_entry(first) {
                Some(place) => format!(
                    "请先处理待处理记录里的这一条：{first}（共 {count} 项）。{place}，再升级此账户的云端跳转服务"
                ),
                None => match self.db.resume_hint(first) {
                    // One more click usually finishes it; clearing stays allowed.
                    Some(step) => format!(
                        "待处理记录里还有这一条：{first}（共 {count} 项）。请先{step}；实在做不了，也可以到页面上方「查看待处理记录」里核对后清除它。然后再升级此账户的云端跳转服务"
                    ),
                    None => format!(
                        "请先到页面上方「查看待处理记录」里核对并清除：{first}（共 {count} 项），再升级此账户的云端跳转服务"
                    ),
                },
            });
        }
        let pools = self
            .db
            .pending_pool_changes
            .iter()
            .filter(|p| concerns(self.db.pool_change_accounts(p)))
            .count();
        let monitors: Vec<_> = self
            .db
            .pending_monitor_changes
            .iter()
            .filter(|p| p.account_id == account_id)
            .collect();
        let rotations: Vec<_> = self
            .db
            .pending_selftest_rotations
            .iter()
            .filter(|p| p.account_id == account_id)
            .collect();
        let blocker = if pools > 0 {
            Some(format!("平台地址同步（共 {pools} 项）"))
        } else if let Some(first) = monitors.first() {
            Some(format!(
                "账户{}的监测名单同步（共 {} 项）",
                label(&first.account_id),
                monitors.len()
            ))
        } else {
            rotations.first().map(|first| {
                format!(
                    "账户{}的检测密钥轮换（共 {} 项）",
                    label(&first.account_id),
                    rotations.len()
                )
            })
        };
        if let Some(blocker) = blocker {
            return Err(format!(
                "请先用页面上方“……项变更可继续处理”那一栏把它做完：{blocker}，再升级此账户的云端跳转服务"
            ));
        }
        Ok(())
    }

    pub(super) fn prepare_worker_upgrade(
        &mut self,
        kind: &str,
        account_id: &str,
    ) -> Result<Value, String> {
        if kind == "dismiss_worker_upgrade" {
            self.local_worker_upgrade_pending(account_id)?;
            return serde_json::to_value(self.make_plan(
                "解除本机升级记录",
                vec!["仅删除这次升级的本机待处理记录，云端内容、设置、密钥与计划任务保持当前状态".into()],
                vec!["应先核对云端实际状态；解除后仍要求源码与资源清单一致，外部改动不会被覆盖。需要时重新找回或重建资源".into()],
                PlanKind::DismissWorkerUpgrade { account_id: account_id.into() },
            )).map_err(|_| "无法建立升级计划".into());
        }
        self.require_credentials(account_id)?;
        let resources = self
            .account(account_id)?
            .resources
            .as_ref()
            .ok_or("此账户没有已登记的 Worker/KV")?;
        let domains: Vec<_> = self
            .db
            .domains
            .iter()
            .filter(|d| d.account_id == account_id)
            .map(|d| format!("{} /{}/", d.host, d.prefix))
            .collect();
        let (title, plan_kind, steps, warnings) = match kind {
            "enable_click_stats" | "disable_click_stats" => {
                self.require_upgrade_start(account_id)?;
                let enabled = kind == "enable_click_stats";
                click_stats::dataset_name(&resources.namespace)?;
                (if enabled { "启用点击统计" } else { "关闭点击统计" },
                    PlanKind::SetClickStats { account_id: account_id.into(), target_hash: bundled_source_hash(), enabled },
                    vec![format!("{}此账户全部已导入域名的点击统计：{}", if enabled { "启用" } else { "关闭" }, if domains.is_empty() { "无".into() } else { domains.join("、") }),
                        if enabled { "核对云端归属及分析读取权限后部署本版本转发程序，启用 Analytics Engine；默认开启防刷，保留此前主动关闭的选择".into() } else { "保留当前转发程序，仅移除统计绑定；之后不再向该数据集写入点击事件".into() },
                        "保留链接、检测密钥、兼容设置和计划任务；上传未确认时保留恢复记录，不重复上传".into()],
                    if enabled { vec!["分类不能确认真人；30 分钟去重仅为估算，跨节点或服务重启可能重复计入，预览与预取单独统计".into(),
                        "Cloudflare 可能采样，统计有延迟；Analytics Engine 的用量、收费和保留期遵循账户的服务方案".into(),
                        "事件包含短链主机、目录、名称及固定分类，不记录 IP、原始 UA、来源、查询参数、跳转目标或邀请码".into()] }
                    else { vec!["关闭不会删除已存历史事件；历史数据按 Cloudflare 的保留策略到期。此应用关闭后不再查询统计".into()] })
            }
            "enable_click_protection" | "disable_click_protection" => {
                self.require_upgrade_start(account_id)?;
                let enabled = kind == "enable_click_protection";
                (if enabled { "开启高频访问保护" } else { "关闭高频访问保护" },
                    PlanKind::SetClickProtection { account_id: account_id.into(), target_hash: bundled_source_hash(), enabled },
                    vec![format!("{}此账户全部已导入域名的防刷保护：{}", if enabled { "开启" } else { "关闭" }, if domains.is_empty() { "无".into() } else { domains.join("、") }),
                        if enabled { "部署本版本转发程序：同一 IP、同一条短链约每 10 秒最多 100 次，超出时暂时返回 429，下一窗口自动恢复".into() } else { "保留当前转发程序，仅关闭高频限速；保留统计、去重和链接数据，之后升级也保留关闭选择".into() },
                        "不添加验证码或中间页；保留跳转目标和邀请码。上传未确认时保留恢复记录，不重复上传".into()],
                    vec!["限速按 Cloudflare 节点近似计算，共享 IP 的访问可能叠加；无法阻挡所有分布式攻击或保证不产生用量".into(),
                        "限速服务异常时继续跳转；统计去重不阻止正常重复访问".into()])
            }
            "upgrade_worker" => {
                self.require_upgrade_start(account_id)?;
                ("升级云端转发功能", PlanKind::UpgradeWorker { account_id: account_id.into(), target_hash: bundled_source_hash() },
                    vec![format!("升级此账户的转发程序 {}，影响全部已导入域名：{}", resources.script, if domains.is_empty() { "无".into() } else { domains.join("、") }),
                        "先核对云端归属、源码、设置与计划任务，保留检测密钥绑定；应用更新不会自动执行此升级".into(),
                        "默认开启高频防刷，保留此前主动关闭的选择；已开启统计的账户将开始记录 30 分钟估算去重".into()],
                    vec!["旧名称保留精确匹配；其他大小写先匹配小写名称，再匹配唯一旧名称。目录前缀与跳转目标不变".into(),
                        "上传或核对失败会保留恢复记录；仅在明确确认计划后执行，恢复不会重新上传".into()])
            }
            "resume_worker_upgrade" => {
                self.worker_upgrade_pending(account_id)?;
                ("核对 Worker 变更", PlanKind::ResumeWorkerUpgrade { account_id: account_id.into() },
                        vec!["只回读 Worker 内容、设置与计划任务；目标版本验证通过时仅修复资源清单".into(),
                            "仍读到原版本时保留待处理记录，稍后再次核对；结束记录需单独确认本机解除计划".into()],
                        vec!["不会重新上传脚本、读取或轮换密钥；未知源码停止写入，请人工核对后解除本机升级记录".into()])
            }
            _ => return Err("不支持此升级操作".into()),
        };
        serde_json::to_value(self.make_plan(title, steps, warnings, plan_kind))
            .map_err(|_| "无法建立升级计划".into())
    }

    fn worker_upgrade_pending(&self, account_id: &str) -> Result<PendingWorkerUpgrade, String> {
        let p = self.local_worker_upgrade_pending(account_id)?;
        let r = self
            .account(account_id)?
            .resources
            .as_ref()
            .ok_or("账户资源未登记")?;
        if r.script != p.resources.script || r.namespace != p.resources.namespace {
            return Err("本机资源身份已变化，停止升级恢复".into());
        }
        Ok(p)
    }

    fn local_worker_upgrade_pending(
        &self,
        account_id: &str,
    ) -> Result<PendingWorkerUpgrade, String> {
        self.account(account_id)?;
        let p = self
            .db
            .pending_worker_upgrades
            .iter()
            .find(|p| p.account_id == account_id)
            .ok_or("此账户没有待处理升级")?;
        Ok(p.clone())
    }

    fn upgrade_note(
        &mut self,
        account_id: &str,
        phase: WorkerUpgradePhase,
        note: &str,
    ) -> Result<(), String> {
        self.persist_rotation_mutation(|db| {
            let p = db
                .pending_worker_upgrades
                .iter_mut()
                .find(|p| p.account_id == account_id)
                .ok_or("升级记录不存在")?;
            p.phase = phase;
            let journal = p.journal.clone();
            set_journal_note(&mut db.pending_operations, &journal, note)?;
            Ok(())
        })
    }

    pub(super) fn dismiss_worker_upgrade(&mut self, account_id: &str) -> Result<(), String> {
        let p = self.local_worker_upgrade_pending(account_id)?;
        self.persist_rotation_mutation(|db| {
            db.pending_worker_upgrades
                .retain(|v| v.account_id != account_id);
            clear_journal(&mut db.pending_operations, &p.journal)
        })
    }

    async fn read_upgrade_manifest(
        &self,
        token: &str,
        account_id: &str,
        resources: &Resources,
    ) -> Result<Value, String> {
        let raw = self
            .cloud
            .read_value(token, account_id, &resources.namespace, MANIFEST_KEY)
            .await
            .map_err(problem)?
            .ok_or("云端资源清单缺失")?;
        validated_manifest(&raw, account_id, resources)
    }

    async fn read_upgrade_settings(
        &self,
        token: &str,
        account_id: &str,
        resources: &Resources,
    ) -> Result<Value, String> {
        let raw = self
            .cloud
            .script_settings(token, account_id, &resources.script)
            .await
            .map_err(problem)?;
        normalized_settings(&raw["result"], &resources.namespace)
    }

    async fn read_upgrade_schedules(
        &self,
        token: &str,
        account_id: &str,
        resources: &Resources,
    ) -> Result<Value, String> {
        normalized_schedules(
            &self
                .cloud
                .schedules(token, account_id, &resources.script)
                .await
                .map_err(problem)?,
        )
    }

    pub(super) async fn apply_worker_upgrade(
        &mut self,
        account_id: &str,
        target_hash: &str,
        click_stats_enabled: Option<bool>,
        click_protection_enabled: Option<bool>,
    ) -> Result<(), String> {
        self.require_upgrade_start(account_id)?;
        if target_hash != bundled_source_hash() {
            return Err("应用目标版本已变化，请重新准备升级计划".into());
        }
        let resources = self
            .account(account_id)?
            .resources
            .clone()
            .ok_or("账户资源未登记")?;
        let token = Zeroizing::new(keyring_get(account_id, "token")?);
        self.verify_resource_source(&token, account_id, &resources)
            .await?;
        let manifest = self
            .read_upgrade_manifest(&token, account_id, &resources)
            .await?;
        let settings = self
            .read_upgrade_settings(&token, account_id, &resources)
            .await?;
        let mut target_settings = settings.clone();
        if let Some(enabled) = click_stats_enabled {
            let bindings = target_settings["bindings"]
                .as_array_mut()
                .ok_or("Worker 绑定格式无效")?;
            bindings.retain(|b| b["name"] != "CLICK_EVENTS");
            if enabled {
                bindings.push(click_stats::binding(&resources.namespace)?);
            }
            bindings.sort_by(|a, b| a["name"].as_str().cmp(&b["name"].as_str()));
        }
        if click_stats_enabled != Some(false) {
            traffic_guard::configure(
                &mut target_settings,
                &resources.namespace,
                click_protection_enabled,
            )?;
        }
        let schedules = self
            .read_upgrade_schedules(&token, account_id, &resources)
            .await?;
        let source = self
            .cloud
            .script_content(&token, account_id, &resources.script)
            .await
            .map_err(problem)?;
        let previous_hash = hex::encode(Sha256::digest(&source));
        if manifest["sourceHash"] != previous_hash {
            return Err("Worker 与清单已变化，停止升级".into());
        }
        // Disabling a feature changes only bindings, never the user's code.
        let preserve_source =
            click_stats_enabled == Some(false) || click_protection_enabled == Some(false);
        let effective_target_hash = if preserve_source {
            previous_hash.clone()
        } else {
            target_hash.to_owned()
        };
        if previous_hash == effective_target_hash && settings == target_settings {
            return Ok(());
        }
        if click_stats_enabled == Some(true) {
            self.cloud
                .analytics_read_preflight(&token, account_id)
                .await
                .map_err(|error| error.message().to_owned())?;
        }
        // Re-read the complete preflight immediately before creating durable
        // intent. This detects changes between independent discovery requests.
        if self
            .read_upgrade_manifest(&token, account_id, &resources)
            .await?
            != manifest
            || self
                .read_upgrade_settings(&token, account_id, &resources)
                .await?
                != settings
            || self
                .read_upgrade_schedules(&token, account_id, &resources)
                .await?
                != schedules
        {
            return Err("Worker 设置、计划任务或清单已变化，停止升级".into());
        }
        let latest_source = self
            .cloud
            .script_content(&token, account_id, &resources.script)
            .await
            .map_err(problem)?;
        if hex::encode(Sha256::digest(latest_source)) != previous_hash {
            return Err("Worker 源码在预检期间变化，停止升级".into());
        }
        let journal = format!("升级 Worker {} ({})", account_id, random_id());
        self.persist_rotation_mutation(|db| {
            db.pending_operations.push(journal.clone());
            db.pending_worker_upgrades.push(PendingWorkerUpgrade {
                account_id: account_id.into(),
                resources: resources.clone(),
                previous_hash,
                target_hash: effective_target_hash,
                manifest,
                settings: settings.clone(),
                target_settings: Some(target_settings.clone()),
                schedules,
                journal,
                phase: WorkerUpgradePhase::Prepared,
            });
            Ok(())
        })?;
        if let Err(error) = self
            .cloud
            .upload_worker_upgrade(
                &token,
                account_id,
                &resources.script,
                &resources.namespace,
                &target_settings,
                if preserve_source {
                    &source
                } else {
                    include_bytes!("../../edge/worker.mjs")
                },
            )
            .await
        {
            // A definite refusal (4xx other than 429, or success:false) means the
            // upload was not applied: drop this upgrade's record in one commit.
            // 429 and uncertain outcomes keep the record for verification.
            if !error.uncertain && !error.message.contains("HTTP 429") {
                let journal = self.local_worker_upgrade_pending(account_id)?.journal;
                if let Err(persist_error) = self.persist_rotation_mutation(|db| {
                    db.pending_worker_upgrades
                        .retain(|v| v.account_id != account_id);
                    clear_journal(&mut db.pending_operations, &journal)
                }) {
                    return Err(format!(
                        "{}；{persist_error}，升级记录未清除，请用页面上方“……项变更可继续处理”那一栏里的「继续核对升级」按钮核对",
                        error.message
                    ));
                }
                // Local snapshot checks fail before anything is sent.
                let sent = error.message.contains("HTTP") || error.message.contains("云端拒绝");
                return Err(format!(
                    "{}（{}），云端未改变，可稍后重新操作",
                    if sent {
                        "Cloudflare 拒绝了这次上传"
                    } else {
                        "这次上传没有发出"
                    },
                    error.message
                ));
            }
            self.upgrade_note(
                account_id,
                if error.uncertain {
                    WorkerUpgradePhase::UploadUncertain
                } else {
                    WorkerUpgradePhase::Prepared
                },
                "上传未确认；请用页面上方“……项变更可继续处理”那一栏里的「继续核对升级」按钮核对，禁止重复上传",
            )?;
            return Err(error.message);
        }
        self.resume_worker_upgrade(account_id).await
    }

    pub(super) async fn resume_worker_upgrade(&mut self, account_id: &str) -> Result<(), String> {
        self.require_credentials(account_id)?;
        let pending = self.worker_upgrade_pending(account_id)?;
        let token = Zeroizing::new(keyring_get(account_id, "token")?);
        let result = self.finish_worker_upgrade(&pending, &token).await;
        if let Err(error) = &result {
            let phase = self.worker_upgrade_pending(account_id)?.phase;
            self.upgrade_note(
                account_id,
                if phase == WorkerUpgradePhase::ManifestUncertain {
                    phase
                } else {
                    WorkerUpgradePhase::VerificationFailed
                },
                "升级核对尚未完成；保留记录，不重新上传",
            )?;
            return Err(format!(
                "{error}；请用页面上方“……项变更可继续处理”那一栏里的「继续核对升级」按钮再核对，必要时点旁边的「解除本机升级记录」"
            ));
        }
        result
    }

    async fn finish_worker_upgrade(
        &mut self,
        p: &PendingWorkerUpgrade,
        token: &str,
    ) -> Result<(), String> {
        let content = self
            .cloud
            .script_content(token, &p.account_id, &p.resources.script)
            .await
            .map_err(problem)?;
        let hash = hex::encode(Sha256::digest(content));
        if hash != p.previous_hash && hash != p.target_hash {
            return Err("Worker 为未知外部版本，禁止任何云端写入；请人工核对后使用解除本机升级记录，再按现有流程找回或重建".into());
        }
        if hash == p.previous_hash && hash != p.target_hash {
            // A stale content read, including after a crash or a confirmed
            // resume, cannot prove an upload never took effect. Only a separate
            // explicit local dismissal may abandon this recovery record.
            return Err("当前仍读取到旧版本，可能尚未同步或上传尚未完成；保留升级记录，请稍后确认恢复计划核对，尚未写入资源清单；结束记录需单独确认本机解除计划".into());
        }
        let manifest = self
            .read_upgrade_manifest(token, &p.account_id, &p.resources)
            .await?;
        let settings = self
            .read_upgrade_settings(token, &p.account_id, &p.resources)
            .await?;
        let schedules = self
            .read_upgrade_schedules(token, &p.account_id, &p.resources)
            .await?;
        let target_settings = p.target_settings.as_ref().unwrap_or(&p.settings);
        // Old journals never intended a settings-only change. Keep their old
        // stale-content rule; new settings-only changes require target readback.
        if hash == p.previous_hash && p.target_settings.is_none() {
            return Err("当前仍读取到旧版本；保留升级记录，请稍后核对".into());
        }
        if schedules != p.schedules {
            return Err("Worker 计划任务已变化，停止修复清单".into());
        }
        let mut target_manifest = p.manifest.clone();
        target_manifest["sourceHash"] = json!(p.target_hash);
        if manifest != p.manifest && manifest != target_manifest {
            return Err("资源清单已被外部修改，停止修复".into());
        }
        // Missing secret bindings have an explicit safe terminal state. No
        // secret is read or recreated here; existing repair flows handle them.
        let mut without_bindings = settings.clone();
        without_bindings["bindings"] = target_settings["bindings"].clone();
        if without_bindings != *target_settings {
            return Err("Worker 非秘密设置已变化，停止修复清单".into());
        }
        let original = target_settings["bindings"]
            .as_array()
            .ok_or("升级绑定快照无效")?;
        let actual = settings["bindings"].as_array().ok_or("升级绑定快照无效")?;
        if actual.iter().any(|v| !original.contains(v))
            || original
                .iter()
                .filter(|v| !actual.contains(v))
                .any(|v| v["type"] != "secret_text")
        {
            return Err("Worker 绑定已变化，停止修复清单".into());
        }
        let missing_selftest = original
            .iter()
            .any(|v| v["name"] == "SELFTEST_KEY" && !actual.contains(v));
        let missing_probe = original
            .iter()
            .any(|v| v["name"] == "PROBE_KEY" && !actual.contains(v));
        if manifest != target_manifest {
            self.upgrade_note(
                &p.account_id,
                WorkerUpgradePhase::ManifestUncertain,
                "目标脚本已核对，正在修复资源清单",
            )?;
            self.cloud
                .write_value(
                    token,
                    &p.account_id,
                    &p.resources.namespace,
                    MANIFEST_KEY,
                    &target_manifest.to_string(),
                )
                .await
                .map_err(problem)?;
        }
        if self
            .read_upgrade_manifest(token, &p.account_id, &p.resources)
            .await?
            != target_manifest
        {
            return Err("资源清单写后核对失败".into());
        }
        self.persist_rotation_mutation(|db| {
            let account = db
                .accounts
                .iter_mut()
                .find(|a| a.id == p.account_id)
                .ok_or("账户不存在")?;
            account.needs_selftest_key |= missing_selftest;
            account.needs_monitor_key |= missing_probe;
            db.pending_worker_upgrades
                .retain(|v| v.account_id != p.account_id);
            clear_journal(&mut db.pending_operations, &p.journal)
        })
    }
}
