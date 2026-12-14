export type Zone = { id: string; name: string; status: string };
export type Account = { id: string; label: string; cloudflareName?: string; zones?: Zone[]; zoneCount: number; checkedAt: string | null; hasResources: boolean; needsSelftestKey: boolean; needsCredentialMigration?: boolean; needsTokenRecovery?: boolean; needsMonitorKey?:boolean; monitorEnabled?: boolean; monitorEndpoint?: string };
export type Domain = { id: string; accountId: string; zoneId: string; host: string; prefix: string; routeId: string };
export type Link = { domainId: string; slug: string; cnUrl: string; defaultUrl: string; updated: string; poolId?: string; code?: string };
export type PendingAction = {kind:'resume_pool_sync'|'delete_pool'|'resume_monitor'|'resume_selftest_rotation'|'recover_selftest_rotation'|'recover_selftest_resources'|'resume_worker_upgrade';poolId:string|null;accountId:string|null;label:string};
export type State = { accounts: Account[]; domains: Domain[]; links: Link[]; pendingOperations: string[]; pendingActions:PendingAction[]; pools?: Pool[]; appVersion?: string };
/** One-off result of `import_token`; returned beside the state, never stored. */
export type ImportReport = { imported: { id: string; name: string }[]; skipped: { id: string; label: string }[]; rejected: { id: string; name: string; reason: string }[] };
/** One-off result of `import_config`; returned beside the state, never stored. Older backends omit it. */
export type ConfigImportReport = { domainsAdded: number; linksAdded: number; poolsAdded: number; linksExisting: number; linksDiffering: number };
export type Plan = { id: string; title: string; steps: string[]; warnings: string[]; expiresAt: string; domainTakeoverConfirmation?: string; credentialMigrationConfirmation?: string };
export type Check = { label: string; ok: boolean; message: string };
export type DomainCheck = Check & { level?: 'pass' | 'warning' | 'error'; reason?: string };
export type DomainPreparation = { host: string; prefix: string; dnsMode?: 'system' | 'public'; candidates: { accountId: string; label: string; zoneId: string; status: string }[]; checks: DomainCheck[]; canApply: boolean; plan?: Plan };
export type DomainDnsPreparation = { host: string; candidates: { accountId: string; label: string; zoneId: string; status: string }[]; checks: DomainCheck[]; dnsStatus: 'ready'|'missing'|'dnsOnly'|'unsupported'|'conflict'|'readFailed'; actions: { kind: 'createPlaceholder'|'enableProxy'; recordType: string; name: string }[]; canApply: boolean; plan?: Plan };
export type Selftest = { status: 'passed' | 'pending' | 'failed' | 'key_missing'; message: string; checks: (Check & {reason?: string})[] };
export type UpdateProgress = {phase:'checking'|'downloading'|'verifying'|'installing'};
export type UpdateCancellation = {status:'cancel_requested';message:string};
export type UpdateStatus = { status: 'unavailable' | 'up_to_date' | 'available' | 'installed'; currentVersion?: string; version?: string; notes?: string };
export type Action = 'get_state' | 'token_template' | 'import_token' | 'rename_account' | 'remove_account' | 'refresh_accounts' | 'refresh_domains' | 'prepare_domain' | 'prepare_domain_dns' | 'prepare_change' | 'apply_plan' | 'selftest_link' | 'export_config' | 'import_config' | 'check_update' | 'install_update' | 'cancel_update' | 'prepare_monitor' | 'disable_monitor' | 'resume_monitor' | 'check_link_targets' | 'check_pool_health' | 'get_link_stats' | 'get_stats_center' | 'get_click_protection' | 'check_link_redirect';
export type DnsMode = 'system'|'public'|'mainland';
/**
 * One target address checked by the automatic patrol. Only the host is reported, never the full address.
 * `id`: stable within the link (`candidate:<candidate id>`, `official`, `manual-cn`, `manual-default`);
 * older backends omit it, and then `<role>:<host>` stands in.
 * `primary`: the address visitors are normally sent to (the first enabled mainland address; always true
 * for the official link). Older backends omit it, which reads as primary.
 */
export type RedirectTargetCheck = {id?:string;role:'mainland'|'official';label:string;host:string;status:'passed'|'failed'|'unknown';reason:string;message:string;dnsMode:DnsMode;primary?:boolean};
/** Payload of `check_link_redirect`. `fresh` skips the backend's short-lived cache of addresses that opened fine. */
export type RedirectCheckRequest = {domainId:string;slug:string;fresh?:true};
/**
 * `status`/`part`/`reason`/`message` sum the whole check up: where the problem is, the short link's own
 * redirect or one of its target addresses. `redirectStatus`/`redirectReason` are the redirect step's own
 * verdict, and each entry of `targets` carries its own; when the redirect failed the targets were not
 * checked and `targets` is empty. Older backends omit the redirect fields.
 */
export type RedirectCheck = {status:'passed'|'failed'|'unknown';message:string;reason?:string;checkedAt:string;dnsMode:DnsMode;part?:'redirect'|'target'|null;targets?:RedirectTargetCheck[];poolId?:string|null;poolName?:string|null;
  redirectStatus?:'passed'|'failed'|'unknown';redirectReason?:string|null};

export type ClickStatsDays = 1 | 7 | 30;
export type ClickStatsStatus = 'ready' | 'disabled' | 'no_data' | 'permission_denied' | 'unavailable';
export type ClickStatsTotals = {total: number; likelyHuman: number; likelyBot: number; unknown: number; previews: number; prefetches: number; dedup?: {first:number;repeat:number}};
export type ClickProtection = {accountId:string;status:'enabled'|'disabled'|'upgrade_required';limit:number;periodSeconds:number;checkedAt:string};
export type ClickStats = {
  status: ClickStatsStatus;
  message: string;
  domainId: string;
  slug: string;
  days: ClickStatsDays;
  queriedAt: string;
  estimated: true;
  totals?: ClickStatsTotals;
};
export type StatsCenterRow = {domainId: string; slug: string; totals: ClickStatsTotals};
export type StatsCenterReport = {
  readSessionId?: string;
  status: ClickStatsStatus;
  message: string;
  accountId: string;
  domainId: string | null;
  days: ClickStatsDays;
  page: number;
  pageSize: 25;
  totalLinks: number;
  queriedAt: string;
  estimated: true;
  totals?: ClickStatsTotals;
  rows?: StatsCenterRow[];
};

export type TargetTemplate = {prefix:string;suffix:string};
export type PoolCandidate = TargetTemplate & {id:string;enabled:boolean};
export type Pool = {id:string;name:string;official:TargetTemplate;candidates:PoolCandidate[];updated:string;accountIds:string[];syncStatus?:{accountId:string;status:string;message:string}[]};
export type TargetReport = {checkedAt:string;dnsMode?:'system'|'public';checks:{label:string;status:'passed'|'failed'|'unknown';message:string;checkedAt:string;source:'local';url:string;reason?:string;stage?:string;dnsMode?:DnsMode}[]};
export type PoolHealth = {poolId:string;accounts:{accountId:string;source:'mainland_provider'|'unconfigured'|'unknown';checkedAt:string|null;status:'healthy'|'unhealthy'|'unknown';candidates:{id:string;status:'healthy'|'unhealthy'|'unknown';checkedAt:string|null;message:string}[]}[]};
