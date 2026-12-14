import { useEffect, useRef, useState } from 'react';
import Dialog from './Dialog';
import { preview } from './bridge';
import type { MonitorAlert } from './useRedirectMonitor';
import './RedirectMonitor.css';

/** Rows shown in the window; the rest are counted in one line. */
export const MAX_ALERT_ROWS = 6;

export type AlertRow = {key:string;text:string;links:number;part:'redirect'|'target';poolId:string|null};

function problem(reason:string) {
  if (reason === 'dns_unresolvable') return '域名已经解析不出来';
  if (reason === 'http_missing') return '打开后显示页面不存在';
  if (reason === 'http_server_error') return '网站服务器报错';
  return '打不开';
}

function shortLink(alert:MonitorAlert) {
  return alert.domain ? `${alert.domain.host}/${alert.domain.prefix}/${alert.link.slug}` : alert.link.slug;
}

/**
 * One row per cause: links whose target failed for the same 平台地址, host and
 * problem share a row with a count. A failed redirect is listed per link.
 */
export function groupAlerts(alerts:MonitorAlert[]):{rows:AlertRow[];hidden:number} {
  const targets = new Map<string,{row:AlertRow;links:Set<string>}>();
  const redirects:AlertRow[] = [];
  for (const alert of alerts) {
    const {record} = alert;
    const issues = record.part === 'target' ? record.issues || [] : [];
    if (!issues.length) {
      redirects.push({key:`redirect:${alert.key}`,text:`${shortLink(alert)}：${record.message}`,links:1,part:'redirect',poolId:record.poolId || null});
      continue;
    }
    for (const issue of issues) {
      const key = JSON.stringify([record.poolId || '',issue.role,issue.host,issue.reason]);
      let group = targets.get(key);
      if (!group) {
        const owner = record.poolName ? `${record.poolName} 的` : '';
        group = {row:{key,text:`${owner}${issue.label} ${issue.host} ${problem(issue.reason)}`,links:0,part:'target',poolId:record.poolId || null},links:new Set()};
        targets.set(key,group);
      }
      group.links.add(alert.key);
    }
  }
  const grouped = [...targets.values()].map(({row,links}) => ({...row,links:links.size}))
    .sort((left,right) => right.links - left.links);
  const rows = [...grouped,...redirects];
  return {rows:rows.slice(0,MAX_ALERT_ROWS),hidden:Math.max(0,rows.length - MAX_ALERT_ROWS)};
}

/** Bounces the Dock icon (macOS) or flashes the taskbar (Windows) without taking focus. */
export function requestAttention() {
  if (preview) return;
  // Loaded on demand like the other window APIs; outside the desktop app this
  // fails quietly.
  void import('@tauri-apps/api/window')
    .then(({getCurrentWindow,UserAttentionType}) => getCurrentWindow().requestUserAttention(UserAttentionType.Critical))
    .catch(() => {});
}

/**
 * Opens the alert window when a link newly enters a confirmed failure. A batch
 * already shown does not open it again; once every failed link has passed again
 * the memory is cleared. While `blocked` (another window is open or an
 * operation is running) the window waits.
 */
export function useMonitorAlertPopup({alerts,alertKeys,blocked}:{alerts:MonitorAlert[];alertKeys:Set<string>;blocked:boolean}) {
  const seen = useRef(new Set<string>());
  const [pending,setPending] = useState(false);
  const [shown,setShown] = useState<MonitorAlert[]|null>(null);
  const shownRef = useRef(shown);
  shownRef.current = shown;
  useEffect(() => {
    if (!alertKeys.size) {
      seen.current.clear();
      setPending(false);
      return;
    }
    for (const key of seen.current) if (!alertKeys.has(key)) seen.current.delete(key);
    const fresh = alerts.some(alert => !seen.current.has(alert.key));
    for (const alert of alerts) seen.current.add(alert.key);
    if (!fresh) return;
    // Already on screen: show the new failures in the same window.
    if (shownRef.current) setShown(alerts);
    else setPending(true);
  },[alerts,alertKeys]);
  useEffect(() => {
    if (!pending || shown || blocked) return;
    setPending(false);
    if (!alerts.length) return;
    setShown(alerts);
    requestAttention();
  },[pending,shown,blocked,alerts]);
  return {shown,close:() => setShown(null)};
}

type Props = {alerts:MonitorAlert[];onClose:()=>void;onOpenPools:()=>void;onShowAttention:()=>void};

export default function MonitorAlertDialog({alerts,onClose,onOpenPools,onShowAttention}:Props) {
  const {rows,hidden} = groupAlerts(alerts);
  // A broken 平台地址 is fixed on its page; anything else starts from the list.
  const toPools = rows.some(row => row.part === 'target' && row.poolId);
  return <Dialog title="有短链接现在打不开" onClose={onClose} footer={<>
    <button type="button" className="button ghost" onClick={onClose}>知道了</button>
    <button type="button" className="button primary" data-autofocus onClick={toPools ? onOpenPools : onShowAttention}>{toPools ? '去平台地址' : '查看需关注'}</button>
  </>}>
    <p className="modal-paragraph">自动巡检连续两次查到下面的问题，访客现在点这些短链接会打不开或去错地方。</p>
    <ul className="monitor-alert-list">
      {rows.map(row => <li key={row.key}>{row.text}{row.part === 'target' && ` · 影响 ${row.links} 条短链接`}</li>)}
    </ul>
    {hidden > 0 && <p className="monitor-alert-more">另有 {hidden} 条没有列出，在短链接列表里点「只看需关注」可以看到全部。</p>}
  </Dialog>;
}
