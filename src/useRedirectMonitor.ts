import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { dispatch, preview } from './bridge';
import type { DnsMode, Domain, Link, Pool, RedirectCheck, RedirectCheckRequest, RedirectTargetCheck, State } from './types';

export const MONITOR_INTERVAL_MS = 12 * 60 * 60_000;
export const CONFIRM_DELAY_MS = 60_000;
/** The local preview's alert example (?preview=1&alertPreview=1) confirms after a few seconds, so its window can be seen without waiting. */
export const PREVIEW_CONFIRM_DELAY_MS = 5_000;
const confirmDelay = preview && new URLSearchParams(window.location.search).get('alertPreview') === '1' ? PREVIEW_CONFIRM_DELAY_MS : CONFIRM_DELAY_MS;
export const STALE_AFTER_MS = MONITOR_INTERVAL_MS + 5 * 60_000;
const SPACING_MS = 250;
/** Waits after a "backend busy" reply: 1, 3, then every 10 minutes. */
export const BUSY_BACKOFF_MS = [60_000, 3 * 60_000, 10 * 60_000] as const;
/**
 * A failure counts toward a confirmation only if it was seen failing no more than this long
 * before (measured with the sleep-safe elapsed clock). Older ones start over as a first sighting.
 * While a recheck is being retried after "could not check", the failure does not expire.
 */
export const FAULT_VALID_MS = 10 * 60_000;
/** A recheck that could not finish is tried again after 1, 3, then 10 minutes, at most this many times. */
export const CONFIRM_RETRY_MS = [60_000, 3 * 60_000, 10 * 60_000] as const;
export const CONFIRM_RETRY_LIMIT = 5;
/** A regular check that could not finish (not "backend busy") is tried again after 5, 15 and 60 minutes. */
export const UNKNOWN_RETRY_MS = [5 * 60_000, 15 * 60_000, 60 * 60_000] as const;
const preferenceKey = preview ? 'redirect-monitor-preview-enabled' : 'redirect-monitor-enabled';
// 0.1.29 saved the same timestamp for a round that only checked the redirect.
// Its success must not stand in for a round that also opens the target addresses.
const legacyCompletionKey = `${preferenceKey}-completed-at`;
const completionKey = `${legacyCompletionKey}-v2`;

type Phase = 'healthy' | 'pending' | 'alert' | 'attention';
/** A failed target address of one link: what the alert window groups by. */
export type MonitorIssue = Pick<RedirectTargetCheck,'role'|'label'|'host'|'reason'|'primary'>;
/**
 * One distinct problem of a link: its redirect (`redirect:<reason>`) or one target address
 * (`target:<role>:<host>:<reason>`). Confirmation and "already shown" are tracked per problem,
 * so a different problem never rides on an earlier one's first sighting.
 * Times are on the hook's elapsed clock.
 */
export type MonitorFault = {signature:string; part:'redirect'|'target'; issue?:MonitorIssue; message:string;
  /** Seen failing twice in a row, the second time at least the confirmation delay after the first. */
  confirmed:boolean;
  /** Failed in the latest result. A confirmed problem whose address could not be checked stays, inactive, until it passes. */
  active:boolean; firstFailedAt:number; lastFailedAt:number};
export type MonitorRecord = { identity:string; phase:Phase; checkedAt:string; message:string; dnsMode:DnsMode;
  /** Some confirmed problem has not been seen passing since. */
  unresolvedAlert:boolean;
  faults?:MonitorFault[];
  /** Where the latest problem is: the short link's own redirect or a target address. */
  part?:'redirect'|'target'|null; reason?:string; poolId?:string|null; poolName?:string|null; issues?:MonitorIssue[] };
/** `faults`: the confirmed problems this entry is about. */
export type MonitorAlert = {key:string;link:Link;domain?:Domain;record:MonitorRecord;faults:MonitorFault[]};
export type VisibleMonitorRecord = MonitorRecord & { stale:boolean };
/** `alertTarget` (set by the caller from `alerts`): how many `alert` links failed at a target address rather than at their own redirect. */
export type MonitorSummary = {alert:number;unresolved:number;attention:number;alertTarget?:number};
export type MonitorResultStatus = 'healthy' | 'attention' | 'stale' | 'unverified';
/** `fresh`: skip the backend's cache of recent successes (rechecks and the manual run). */
type CheckFn = (domainId:string, slug:string, fresh?:boolean) => Promise<RedirectCheck>;
type Options = {state:State; paused:boolean; ready:boolean; check?:CheckFn};
type RunKind = 'full' | 'changed' | 'confirm' | 'retry';
type Stage = 'normal' | 'confirm' | 'retry';
type Scheduled = {identity:string;due:number;attempts:number};
type IndexedLink = {link:Link;identity:string;domain?:Domain};

export function monitorKey(link:Link) { return JSON.stringify([link.domainId, link.slug]); }
function domainIdentity(domain?:Domain) {
  return domain && [domain.id,domain.accountId,domain.zoneId,domain.host,domain.prefix,domain.routeId];
}
function poolIdentity(pool?:Pool) {
  return pool && [pool.updated,pool.official,pool.candidates.filter(item => item.enabled).map(item => [item.id,item.prefix,item.suffix])];
}
function linkIdentity(link:Link, domain:unknown, pool:unknown) {
  return JSON.stringify([domain,link.domainId,link.slug,link.updated,link.poolId,link.code,link.cnUrl,link.defaultUrl,pool]);
}
export function monitorIdentity(link:Link, state:State):string {
  return linkIdentity(link,domainIdentity(state.domains.find(item => item.id === link.domainId)),poolIdentity(state.pools?.find(item => item.id === link.poolId)));
}
function indexState(state:State) {
  const domains = new Map(state.domains.map(domain => [domain.id,domain]));
  const domainIdentities = new Map(state.domains.map(domain => [domain.id,domainIdentity(domain)]));
  const poolIdentities = new Map(state.pools?.map(pool => [pool.id,poolIdentity(pool)]));
  return new Map(state.links.map(link => [monitorKey(link),{
    link,domain:domains.get(link.domainId),identity:linkIdentity(link,domainIdentities.get(link.domainId),poolIdentities.get(link.poolId || '')),
  }] satisfies [string,IndexedLink]));
}
function readPreference():boolean { try { return window.localStorage.getItem(preferenceKey) === 'true'; } catch { return false; } }
function writePreference(value:boolean) { try { window.localStorage.setItem(preferenceKey, String(value)); } catch { /* Session choice still works. */ } }
// Persist only a completion timestamp, never identities, URLs, reports or a timer clock.
function readCompletion():string|null {
  try {
    window.localStorage.removeItem(legacyCompletionKey);
  } catch { /* Nothing to clean up. */ }
  try {
    const value = window.localStorage.getItem(completionKey);
    const time = value ? Date.parse(value) : NaN;
    return Number.isFinite(time) && time <= Date.now() ? new Date(time).toISOString() : null;
  } catch { return null; }
}
function writeCompletion(value:string|null) {
  try {
    if (value === null) window.localStorage.removeItem(completionKey);
    else window.localStorage.setItem(completionKey,value);
  } catch { /* Scheduling still works for this session. */ }
}
const dnsModes:unknown[] = ['system','public','mainland'];
const statuses:unknown[] = ['passed','failed','unknown'];
const optionalText = (value:unknown) => value === undefined || value === null || typeof value === 'string';
function validTarget(value:unknown):value is RedirectTargetCheck {
  if (!value || typeof value !== 'object') return false;
  const item = value as Partial<RedirectTargetCheck>;
  return (item.role === 'mainland' || item.role === 'official') && statuses.includes(item.status) && dnsModes.includes(item.dnsMode) &&
    typeof item.label === 'string' && typeof item.host === 'string' && typeof item.reason === 'string' && typeof item.message === 'string' &&
    (item.primary === undefined || item.primary === null || typeof item.primary === 'boolean');
}
function validReport(value:unknown):value is RedirectCheck {
  if (!value || typeof value !== 'object') return false;
  const item = value as Partial<RedirectCheck>;
  return statuses.includes(item.status) &&
    typeof item.message === 'string' && typeof item.checkedAt === 'string' && Number.isFinite(Date.parse(item.checkedAt)) &&
    dnsModes.includes(item.dnsMode) && (item.part === undefined || item.part === null || item.part === 'redirect' || item.part === 'target') &&
    (item.targets === undefined || (Array.isArray(item.targets) && item.targets.every(validTarget))) && optionalText(item.poolId) && optionalText(item.poolName);
}
const defaultCheck:CheckFn = (domainId,slug,fresh) =>
  dispatch<RedirectCheck>('check_link_redirect',(fresh ? {domainId,slug,fresh:true} : {domainId,slug}) satisfies RedirectCheckRequest);

type FoundFault = Pick<MonitorFault,'signature'|'part'|'issue'|'message'>;
/** The distinct problems in one failed result, by signature. */
function failedFaults(result:RedirectCheck):Map<string,FoundFault> {
  const found = new Map<string,FoundFault>();
  if (result.status !== 'failed') return found;
  if (result.part === 'target') {
    for (const item of result.targets || []) {
      if (item.status !== 'failed') continue;
      const signature = `target:${item.role}:${item.host}:${item.reason}`;
      const issue:MonitorIssue = {role:item.role,label:item.label,host:item.host,reason:item.reason};
      if (typeof item.primary === 'boolean') issue.primary = item.primary;
      found.set(signature,{signature,part:'target',issue,message:item.message});
    }
    if (found.size) return found;
  }
  // A redirect failure, or a target failure the report did not itemize.
  const part = result.part === 'target' ? 'target' : 'redirect';
  const signature = `${part}:${result.reason || ''}`;
  found.set(signature,{signature,part,message:result.message});
  return found;
}

export function useRedirectMonitor({state,paused,ready,check = defaultCheck}:Options) {
  const [enabled,setEnabledState] = useState(readPreference);
  const [records,setRecords] = useState<Record<string,MonitorRecord>>({});
  const [active,setActive] = useState(false);
  const [runKind,setRunKind] = useState<RunKind>('full');
  const [progress,setProgress] = useState({done:0,total:0});
  const [lastCompletion,setLastCompletion] = useState<string|null>(readCompletion);
  const restoredSuccess = useRef(lastCompletion);
  const restoredAge = useRef(lastCompletion ? Math.max(0,Date.now() - Date.parse(lastCompletion)) : Infinity);
  const incompleteRound = useRef(false);
  const roundRemaining = useRef(new Map<string,string>());
  const busyResults = useRef(new Set<string>());
  // A paused or busy-blocked full round resumes from roundRemaining.
  const resumeRound = useRef(false);
  const roundTotal = useRef(0);
  const roundAllPassed = useRef(true);
  // When the current round began, and whether it was continued after a stop.
  const roundStartedAt = useRef(0);
  const roundResumed = useRef(false);
  const busyUntil = useRef(0);
  const busyStreak = useRef(0);
  const busyTimer = useRef<number|undefined>(undefined);
  const [clockView,setClockView] = useState({elapsed:0,wall:Date.now()});
  const clock = useRef({elapsed:0,wall:Date.now(),monotonic:performance.now()});
  const indexed = useMemo(() => indexState(state),[state.links,state.domains,state.pools]);
  const indexRef = useRef(indexed);
  const previousScope = useRef<Map<string,IndexedLink>|null>(null);
  const checkRef = useRef(check);
  const gateRef = useRef({enabled,paused,ready});
  const recordsRef = useRef(records);
  const recordTimes = useRef(new Map<string,{identity:string;at:number;age:number}>());
  const mounted = useRef(true);
  const running = useRef(false);
  const dueAt = useRef(lastCompletion ? Math.max(0,Date.parse(lastCompletion) + MONITOR_INTERVAL_MS - Date.now()) : 0);
  const revision = useRef(0);
  const scopeRevision = useRef(0);
  const requestSequence = useRef<Record<string,number>>({});
  const changed = useRef(new Map<string,string>());
  // Rechecks of a failure seen once (`attempts`: how many rechecks already could not finish).
  const confirmations = useRef(new Map<string,Scheduled>());
  const confirmationTimers = useRef(new Map<string,number>());
  // Regular checks that could not finish (`attempts`: which retry this is, from 1).
  const retries = useRef(new Map<string,Scheduled>());
  const retryTimers = useRef(new Map<string,number>());
  // "立即巡检" asks for a round without the backend's success cache.
  const manualRun = useRef(false);
  const roundFresh = useRef(false);
  const drainRef = useRef<() => Promise<void>>(async () => {});
  indexRef.current = indexed;
  checkRef.current = check;
  gateRef.current = {enabled,paused,ready};
  recordsRef.current = records;

  // Wall time catches sleep even on systems whose monotonic clock stops asleep.
  // Monotonic time prevents wall-clock rollback from extending a deadline.
  // Forward jumps conservatively make work due; neither source can reduce age.
  const sampleClock = () => {
    const wall = Date.now();
    const monotonic = performance.now();
    const elapsed = clock.current.elapsed + Math.max(0,wall - clock.current.wall,monotonic - clock.current.monotonic);
    clock.current = {elapsed,wall,monotonic};
    return {elapsed,wall};
  };
  const isOnline = () => typeof navigator === 'undefined' || navigator.onLine !== false;
  const canStart = () => mounted.current && gateRef.current.enabled && gateRef.current.ready && !gateRef.current.paused && isOnline();
  const currentIdentity = (key:string) => indexRef.current.get(key)?.identity;
  const save = (key:string,record:MonitorRecord) => {
    if (!mounted.current) return;
    const at = sampleClock();
    recordTimes.current.set(key,{identity:record.identity,at:at.elapsed,age:Math.max(0,at.wall - Date.parse(record.checkedAt))});
    const next = {...recordsRef.current,[key]:record};
    recordsRef.current = next;
    setRecords(next);
    setClockView(at);
  };
  const unschedule = (store:Map<string,Scheduled>,timers:Map<string,number>,key:string) => {
    const timer = timers.get(key);
    if (timer !== undefined) window.clearTimeout(timer);
    timers.delete(key);
    store.delete(key);
  };
  const schedule = (store:Map<string,Scheduled>,timers:Map<string,number>,key:string,identity:string,delay:number,attempts:number) => {
    unschedule(store,timers,key);
    store.set(key,{identity,due:sampleClock().elapsed + delay,attempts});
    timers.set(key,window.setTimeout(() => {
      timers.delete(key);
      void drainRef.current();
    },delay));
  };
  const clearConfirmation = (key:string) => unschedule(confirmations.current,confirmationTimers.current,key);
  const clearRetry = (key:string) => unschedule(retries.current,retryTimers.current,key);
  const clearAllScheduled = () => {
    for (const key of [...confirmations.current.keys()]) clearConfirmation(key);
    for (const key of [...retries.current.keys()]) clearRetry(key);
  };

  const backingOff = () => busyUntil.current > sampleClock().elapsed;
  const clearBusyWait = () => {
    if (busyTimer.current !== undefined) window.clearTimeout(busyTimer.current);
    busyTimer.current = undefined;
    busyUntil.current = 0;
  };
  // The backend lock is shared by every check, so one busy reply pauses all work.
  const backOff = () => {
    const delay = BUSY_BACKOFF_MS[Math.min(busyStreak.current,BUSY_BACKOFF_MS.length - 1)];
    busyStreak.current++;
    clearBusyWait();
    busyUntil.current = sampleClock().elapsed + delay;
    busyTimer.current = window.setTimeout(() => {
      busyTimer.current = undefined;
      if (mounted.current) setClockView(sampleClock());
      void drainRef.current();
    },delay);
  };

  // 'busy' means not checked: the caller keeps the link queued for this round.
  // `stage`: a regular check, a recheck of a failure seen once, or a retry of a check that could not finish.
  // `attempts`: for a recheck, how many earlier rechecks could not finish; for a retry, which retry this is.
  const checkOne = async (key:string, expectedIdentity:string, stage:Stage = 'normal', attempts = 0, fresh = false):Promise<boolean|null|'busy'> => {
    if (!canStart() || currentIdentity(key) !== expectedIdentity) return null;
    const entry = indexRef.current.get(key)!;
    const seq = (requestSequence.current[key] || 0) + 1;
    requestSequence.current[key] = seq;
    const runRevision = revision.current;
    let result:RedirectCheck;
    if (!entry.domain) result = {status:'unknown',message:'对应域名已不存在。',reason:'domain_missing',checkedAt:new Date().toISOString(),dnsMode:'system'};
    else {
      try { result = await (fresh ? checkRef.current(entry.link.domainId,entry.link.slug,true) : checkRef.current(entry.link.domainId,entry.link.slug)); }
      catch (error) { result = {status:'unknown',message:error instanceof Error ? error.message : '巡检暂时无法完成。',reason:'request_failed',checkedAt:new Date().toISOString(),dnsMode:'system'}; }
    }
    if (!mounted.current || !gateRef.current.enabled || revision.current !== runRevision || requestSequence.current[key] !== seq || currentIdentity(key) !== expectedIdentity) return null;
    if (!validReport(result)) result = {status:'unknown',message:'巡检返回内容无效。',reason:'invalid_report',checkedAt:new Date().toISOString(),dnsMode:'system'};
    if (result.status !== 'passed') { writeCompletion(null); restoredSuccess.current = null; }
    if (result.reason === 'busy') {
      busyResults.current.add(key);
      backOff();
      // Not checked: the recheck or retry stays queued, without using up an attempt.
      if (stage === 'confirm') confirmations.current.set(key,{identity:expectedIdentity,due:busyUntil.current,attempts});
      if (stage === 'retry') retries.current.set(key,{identity:expectedIdentity,due:busyUntil.current,attempts});
      return 'busy';
    }
    busyResults.current.delete(key);
    busyStreak.current = 0;
    const previous = recordsRef.current[key];
    const earlier = previous?.identity === expectedIdentity ? previous.faults || [] : [];
    const now = sampleClock().elapsed;
    let faults:MonitorFault[];
    if (result.status === 'passed') faults = [];
    // Not checked to an answer: nothing is confirmed or recovered.
    else if (result.status === 'unknown') faults = earlier.map(fault => ({...fault,active:false}));
    else {
      const found = failedFaults(result);
      // While a recheck is being retried after "could not check", the first sighting does not
      // expire however long the retries take (this answer may come from that retry or from a round in between).
      const retrying = (stage === 'confirm' && attempts > 0) || (confirmations.current.get(key)?.attempts ?? 0) > 0;
      faults = [...found.values()].map(item => {
        const old = earlier.find(fault => fault.signature === item.signature);
        const valid = !!old && (old.confirmed || retrying || now - old.lastFailedAt <= FAULT_VALID_MS);
        const firstFailedAt = valid ? old.firstFailedAt : now;
        // A quick repeat (e.g. a manual run seconds later) is not a second sighting yet.
        const confirmed = valid && (old.confirmed || now - firstFailedAt >= confirmDelay);
        return {...item,confirmed,active:true,firstFailedAt,lastFailedAt:now};
      });
      // A confirmed problem at an address that did not get an answer this time (or was not reached,
      // because the redirect failed first) has not recovered. Anything else not seen again is gone.
      for (const old of earlier) {
        if (found.has(old.signature) || !old.confirmed || old.part !== 'target' || !old.issue) continue;
        const target = result.part === 'target' ? result.targets?.find(item => item.role === old.issue!.role && item.host === old.issue!.host) : undefined;
        if (!target || target.status === 'unknown') faults.push({...old,active:false});
      }
    }
    const waiting = () => faults.filter(fault => !fault.confirmed);
    if (result.status === 'passed') { clearConfirmation(key); clearRetry(key); }
    else if (result.status === 'failed') {
      clearRetry(key);
      const unconfirmed = waiting();
      if (!unconfirmed.length) clearConfirmation(key);
      // Due a minute after the earliest unconfirmed sighting; a repeat in between does not push it back.
      else schedule(confirmations.current,confirmationTimers.current,key,expectedIdentity,
        Math.max(0,Math.min(...unconfirmed.map(fault => fault.firstFailedAt)) + confirmDelay - now),0);
    } else if (stage === 'confirm') {
      const next = attempts + 1;
      if (next <= CONFIRM_RETRY_LIMIT && waiting().length) schedule(confirmations.current,confirmationTimers.current,key,expectedIdentity,
        CONFIRM_RETRY_MS[Math.min(next - 1,CONFIRM_RETRY_MS.length - 1)],next);
      // Given up: the link stays 需关注 until the next round.
      else faults = faults.filter(fault => fault.confirmed);
    } else if (!confirmations.current.has(key)) {
      faults = faults.filter(fault => fault.confirmed);
      // A missing domain is a local setting; trying again would not change it.
      if (result.reason !== 'domain_missing') {
        if (stage === 'retry') {
          if (attempts < UNKNOWN_RETRY_MS.length) schedule(retries.current,retryTimers.current,key,expectedIdentity,UNKNOWN_RETRY_MS[attempts],attempts + 1);
        } else if (!retries.current.has(key)) schedule(retries.current,retryTimers.current,key,expectedIdentity,UNKNOWN_RETRY_MS[0],1);
      }
    }
    // Otherwise a recheck is already queued for this link; it decides.
    const phase:Phase = result.status === 'passed' ? 'healthy'
      : faults.some(fault => fault.confirmed && fault.active) ? 'alert'
        : faults.some(fault => !fault.confirmed) ? 'pending' : 'attention';
    const issues = result.status === 'failed' && result.part === 'target'
      ? [...failedFaults(result).values()].flatMap(fault => fault.issue ? [fault.issue] : []) : [];
    save(key,{identity:expectedIdentity,phase,checkedAt:result.checkedAt,message:result.message,dnsMode:result.dnsMode,
      unresolvedAlert:faults.some(fault => fault.confirmed),faults,
      part:result.part ?? null,reason:result.reason,poolId:result.poolId ?? null,poolName:result.poolName ?? null,issues});
    return result.status === 'passed';
  };
  const hasWork = () => {
    if (backingOff()) return false;
    const time = sampleClock().elapsed;
    return (indexRef.current.size > 0 && dueAt.current <= time) || changed.current.size > 0
      || [...confirmations.current.values(),...retries.current.values()].some(item => item.due <= time);
  };

  drainRef.current = async () => {
    if (running.current || !canStart() || !hasWork()) return;
    running.current = true;
    setActive(true);
    try {
      // Rechecks first, then retries of checks that could not finish; both go before the round.
      const runDueConfirmations = async () => {
        for (const [store,stage] of [[confirmations.current,'confirm'],[retries.current,'retry']] as const) {
          for (const [key,item] of [...store]) {
            if (!canStart() || backingOff()) return;
            if (store.get(key) !== item || item.due > sampleClock().elapsed) continue;
            if (stage === 'confirm') clearConfirmation(key);
            else clearRetry(key);
            setRunKind(stage);
            // A recheck must see the address as it is now, not a success remembered from minutes ago.
            await checkOne(key,item.identity,stage,item.attempts,stage === 'confirm');
          }
        }
      };
      await runDueConfirmations();
      if (!canStart() || backingOff()) return;
      const full = indexRef.current.size > 0 && dueAt.current <= sampleClock().elapsed;
      // Resume an interrupted round with only the links it has not checked yet.
      const resume = full && resumeRound.current && incompleteRound.current && roundRemaining.current.size > 0;
      const items = !full ? [...changed.current]
        : resume ? [...roundRemaining.current]
          : [...indexRef.current].map(([key,item]) => [key,item.identity] as const);
      if (!items.length) return;
      if (full) {
        if (!resume) {
          incompleteRound.current = true;
          roundRemaining.current = new Map(items);
          roundTotal.current = items.length;
          roundAllPassed.current = true;
          roundStartedAt.current = sampleClock().elapsed;
        }
        roundResumed.current = resume;
        resumeRound.current = false;
        // A round started by "立即巡检" skips the success cache to its end, also after a pause.
        roundFresh.current = (resume && roundFresh.current) || manualRun.current;
        manualRun.current = false;
        restoredSuccess.current = null;
        dueAt.current = sampleClock().elapsed + MONITOR_INTERVAL_MS;
        writeCompletion(null);
      }
      const cycleRevision = revision.current;
      const cycleScope = scopeRevision.current;
      const offset = resume ? Math.max(0,roundTotal.current - items.length) : 0;
      const total = offset + items.length;
      // An interrupted full round stays due and continues where it stopped.
      const interrupt = () => { if (full) { dueAt.current = 0; resumeRound.current = true; } };
      setRunKind(full ? 'full' : 'changed');
      setProgress({done:offset,total});
      let done = 0;
      for (const [key,identity] of items) {
        if (!canStart() || revision.current !== cycleRevision || backingOff()) { interrupt(); break; }
        await runDueConfirmations();
        if (!canStart() || revision.current !== cycleRevision || backingOff()) { interrupt(); break; }
        setRunKind(full ? 'full' : 'changed');
        const passed = await checkOne(key,identity,'normal',0,full && roundFresh.current);
        // Busy is not checked: keep it in this round and in the changed queue.
        if (passed === 'busy') { interrupt(); break; }
        if (passed !== null && currentIdentity(key) === identity && roundRemaining.current.get(key) === identity) roundRemaining.current.delete(key);
        if (full) roundAllPassed.current = roundAllPassed.current && passed === true;
        if (changed.current.get(key) === identity && (passed !== null || currentIdentity(key) !== identity)) changed.current.delete(key);
        if (!canStart() || revision.current !== cycleRevision) { interrupt(); break; }
        done++;
        if (mounted.current) setProgress({done:offset + done,total});
        if (done < items.length) await new Promise<void>(resolve => window.setTimeout(resolve,SPACING_MS));
      }
      if (full && done === items.length && roundRemaining.current.size === 0 && canStart() && revision.current === cycleRevision && scopeRevision.current === cycleScope) {
        incompleteRound.current = false;
        const completedAt = new Date().toISOString();
        setLastCompletion(completedAt);
        // A continued round holds results from before the stop. Count the next
        // interval from its start so they are rechecked before they expire.
        dueAt.current = (roundResumed.current ? roundStartedAt.current : sampleClock().elapsed) + MONITOR_INTERVAL_MS;
        roundFresh.current = false;
        const allHealthy = roundAllPassed.current && confirmations.current.size === 0 && retries.current.size === 0 && changed.current.size === 0 && [...indexRef.current].every(([key,item]) => {
          const record = recordsRef.current[key];
          const time = recordTimes.current.get(key);
          const now = sampleClock();
          return record?.identity === item.identity && record.phase === 'healthy' &&
            Date.parse(record.checkedAt) <= now.wall && !!time && time.age + Math.max(0,now.elapsed - time.at) <= STALE_AFTER_MS;
        });
        writeCompletion(allHealthy ? completedAt : null);
      }
      if (done === items.length && canStart() && revision.current === cycleRevision &&
          roundRemaining.current.size === 0 && changed.current.size === 0 &&
          previousScope.current?.size === indexRef.current.size &&
          [...indexRef.current].every(([key,item]) => previousScope.current?.get(key)?.identity === item.identity)) incompleteRound.current = false;
    } finally {
      running.current = false;
      if (mounted.current) { setActive(false); setClockView(sampleClock()); }
      if (canStart() && hasWork()) void drainRef.current();
    }
  };

  const setEnabled = useCallback((value:boolean) => {
    writePreference(value);
    if (!value) {
      restoredSuccess.current = null;
      incompleteRound.current = false;
      resumeRound.current = false;
      roundRemaining.current.clear();
      busyResults.current.clear();
      busyStreak.current = 0;
      clearBusyWait();
      writeCompletion(null);
      revision.current++;
      clearAllScheduled();
      manualRun.current = false;
      roundFresh.current = false;
      changed.current.clear();
      recordTimes.current.clear();
      recordsRef.current = {};
      setRecords({});
    }
    dueAt.current = 0;
    gateRef.current.enabled = value;
    setEnabledState(value);
    if (value) window.setTimeout(() => void drainRef.current(),0);
  },[]);
  const runNow = useCallback(() => { if (!running.current && canStart()) { dueAt.current = 0; manualRun.current = true; clearBusyWait(); void drainRef.current(); } },[]);

  useEffect(() => {
    mounted.current = true;
    const tick = () => { setClockView(sampleClock()); void drainRef.current(); };
    // Back online: what could not be checked (likely because of the network) is tried right away.
    const online = () => {
      const now = sampleClock().elapsed;
      for (const item of retries.current.values()) item.due = Math.min(item.due,now);
      for (const item of confirmations.current.values()) if (item.attempts > 0) item.due = Math.min(item.due,now);
      tick();
    };
    const interval = window.setInterval(tick,60_000);
    window.addEventListener('online',online);
    window.addEventListener('offline',tick);
    window.addEventListener('focus',tick);
    document.addEventListener('visibilitychange',tick);
    return () => {
      mounted.current = false;
      revision.current++;
      window.clearInterval(interval);
      window.removeEventListener('online',online);
      window.removeEventListener('offline',tick);
      window.removeEventListener('focus',tick);
      document.removeEventListener('visibilitychange',tick);
      clearAllScheduled();
      clearBusyWait();
    };
  },[]);
  useEffect(() => {
    if (!ready) return;
    const previous = previousScope.current;
    previousScope.current = indexed;
    let scopeChanged = false;
    if (previous) {
      scopeChanged = previous.size !== indexed.size || [...indexed].some(([key,item]) => previous.get(key)?.identity !== item.identity);
      if (scopeChanged) {
        restoredSuccess.current = null;
        scopeRevision.current++;
        writeCompletion(null);
        if (incompleteRound.current) {
          for (const [key,identity] of roundRemaining.current) if (indexed.get(key)?.identity !== identity) roundRemaining.current.delete(key);
          for (const [key,item] of indexed) if (previous.get(key)?.identity !== item.identity) roundRemaining.current.set(key,item.identity);
        }
        if (enabled) for (const [key,item] of indexed) if (previous.get(key)?.identity !== item.identity) changed.current.set(key,item.identity);
      }
    }
    for (const [key,item] of confirmations.current) if (currentIdentity(key) !== item.identity) clearConfirmation(key);
    for (const [key,item] of retries.current) if (currentIdentity(key) !== item.identity) clearRetry(key);
    for (const [key,identity] of changed.current) if (currentIdentity(key) !== identity) changed.current.delete(key);
    for (const [key,item] of recordTimes.current) if (currentIdentity(key) !== item.identity) recordTimes.current.delete(key);
    for (const key of busyResults.current) if (!indexed.has(key) || previous?.get(key)?.identity !== indexed.get(key)?.identity) busyResults.current.delete(key);
    const next = Object.fromEntries(Object.entries(recordsRef.current).filter(([key,item]) => currentIdentity(key) === item.identity));
    if (Object.keys(next).length !== Object.keys(recordsRef.current).length) { recordsRef.current = next; setRecords(next); }
    if (scopeChanged && enabled) void drainRef.current();
  },[indexed,ready,enabled]);
  useEffect(() => { if (enabled && ready && !paused) void drainRef.current(); },[enabled,ready,paused]);

  const getRecord = (link:Link):VisibleMonitorRecord|null => {
    if (!enabled) return null;
    const key = monitorKey(link);
    const record = records[key];
    if (!record || record.identity !== indexed.get(key)?.identity) return null;
    const time = recordTimes.current.get(key);
    const age = time ? time.age + Math.max(0,clockView.elapsed - time.at) : Infinity;
    return {...record,stale:Date.parse(record.checkedAt) > clockView.wall || age > STALE_AFTER_MS};
  };
  const summary = useMemo(() => {
    const sum:MonitorSummary = {alert:0,unresolved:0,attention:0};
    if (!enabled) return sum;
    for (const [key,record] of Object.entries(records)) {
      if (record.identity !== indexed.get(key)?.identity) continue;
      const time = recordTimes.current.get(key);
      const stale = Date.parse(record.checkedAt) > clockView.wall || !time || time.age + Math.max(0,clockView.elapsed - time.at) > STALE_AFTER_MS;
      if (record.unresolvedAlert) {
        if (record.phase === 'alert' && !stale) sum.alert++;
        else sum.unresolved++;
      } else if (record.phase === 'attention' || record.phase === 'pending' || stale) sum.attention++;
    }
    return sum;
  },[records,indexed,enabled,clockView]);
  // `alerts`: confirmed problems failing now (shown by the alert window).
  // `unresolved`: every confirmed problem not yet followed by a pass, also when its
  // latest check could not finish or has expired; `alertKeys` are those links.
  const {alerts,alertKeys,unresolved} = useMemo(() => {
    const alerts:MonitorAlert[] = [];
    const unresolved:MonitorAlert[] = [];
    const alertKeys = new Set<string>();
    if (!enabled) return {alerts,alertKeys,unresolved};
    for (const [key,record] of Object.entries(records)) {
      const entry = indexed.get(key);
      if (!entry || record.identity !== entry.identity || !record.unresolvedAlert) continue;
      alertKeys.add(key);
      const confirmed = (record.faults || []).filter(fault => fault.confirmed);
      unresolved.push({key,link:entry.link,domain:entry.domain,record,faults:confirmed});
      const time = recordTimes.current.get(key);
      const stale = Date.parse(record.checkedAt) > clockView.wall || !time || time.age + Math.max(0,clockView.elapsed - time.at) > STALE_AFTER_MS;
      if (record.phase === 'alert' && !stale) alerts.push({key,link:entry.link,domain:entry.domain,record,faults:confirmed.filter(fault => fault.active)});
    }
    return {alerts,alertKeys,unresolved};
  },[records,indexed,enabled,clockView]);
  const scopePending = previousScope.current !== null && (previousScope.current.size !== indexed.size ||
    [...indexed].some(([key,item]) => previousScope.current?.get(key)?.identity !== item.identity));
  let resultStatus:MonitorResultStatus = 'unverified';
  let previousRunAt:string|null = null;
  if (enabled && ready && indexed.size && !active && !running.current && !scopePending && !changed.current.size && !incompleteRound.current) {
    const current = [...indexed].map(([key,item]) => ({key,item,record:records[key],time:recordTimes.current.get(key)}));
    if (current.some(({record,item}) => record?.identity === item.identity && record.phase !== 'healthy')) resultStatus = 'attention';
    else if (!busyResults.current.size && current.every(({record,item}) => record?.identity === item.identity && record.phase === 'healthy')) {
      resultStatus = current.some(({record,time}) => !time || Date.parse(record!.checkedAt) > clockView.wall || time.age + Math.max(0,clockView.elapsed - time.at) > STALE_AFTER_MS) ? 'stale' : 'healthy';
    } else if (!busyResults.current.size && !current.some(({record}) => record) && restoredSuccess.current && !confirmations.current.size) {
      const timestamp = Date.parse(restoredSuccess.current);
      previousRunAt = restoredSuccess.current;
      resultStatus = timestamp > clockView.wall ? 'unverified' : Math.max(clockView.wall - timestamp,restoredAge.current + clockView.elapsed) > STALE_AFTER_MS ? 'stale' : 'healthy';
    }
  }
  const waitingForBackend = enabled && busyUntil.current > clockView.elapsed;
  const nextDue = Math.max(busyUntil.current,Math.min(changed.current.size ? clockView.elapsed : Infinity,dueAt.current,...[...confirmations.current.values(),...retries.current.values()].map(item => item.due)));
  const nextCheckAt = enabled && indexed.size > 0 ? new Date(clockView.wall + Math.max(0,nextDue - clockView.elapsed)).toISOString() : null;
  return {enabled,setEnabled,runNow,active,runKind,progress,lastCompletion,nextCheckAt,getRecord,summary,alerts,alertKeys,unresolved,resultStatus,previousRunAt,waitingForBackend,online:isOnline(),ready,pendingChanges:changed.current.size,totalLinks:indexed.size};
}
