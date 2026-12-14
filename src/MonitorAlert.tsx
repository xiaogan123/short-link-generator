import { useEffect, useMemo, useRef, useState } from 'react';
import Dialog from './Dialog';
import { preview } from './bridge';
import type { MonitorAlert } from './useRedirectMonitor';
import './RedirectMonitor.css';

/** Rows shown in the window; the rest are counted in one line. */
export const MAX_ALERT_ROWS = 6;

/** `backup`: a mainland address visitors are not using now. */
export type AlertRow = {key:string;text:string;links:number;part:'redirect'|'target';poolId:string|null;backup:boolean};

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
 * One row per cause: links whose target failed for the same 平台地址, address role, host,
 * problem and primary/backup standing share a row with a count. A failed redirect is listed
 * per link. The row key is also what the window remembers as "already shown".
 */
export function alertRows(alerts:MonitorAlert[]):AlertRow[] {
  const targets = new Map<string,{row:AlertRow;links:Set<string>}>();
  const perLink = new Map<string,AlertRow>();
  for (const alert of alerts) {
    const {record} = alert;
    for (const fault of alert.faults) {
      const issue = fault.issue;
      if (fault.part !== 'target' || !issue) {
        // A redirect failure, or a target failure the report did not itemize: listed per link.
        const key = `redirect:${alert.key}`;
        if (!perLink.has(key)) perLink.set(key,{key,text:`${shortLink(alert)}：${fault.message}`,links:1,part:'redirect',poolId:record.poolId || null,backup:false});
        continue;
      }
      const backup = issue.role === 'mainland' && issue.primary === false;
      const key = JSON.stringify([record.poolId || '',issue.role,issue.host,issue.reason,!backup]);
      let group = targets.get(key);
      if (!group) {
        const owner = record.poolName ? `${record.poolName} 的` : '';
        group = {row:{key,text:`${owner}${backup ? '备用' : ''}${issue.label} ${issue.host} ${problem(issue.reason)}`,links:0,part:'target',poolId:record.poolId || null,backup},links:new Set()};
        targets.set(key,group);
      }
      group.links.add(alert.key);
    }
  }
  const grouped = [...targets.values()].map(({row,links}) => ({...row,links:links.size}))
    .sort((left,right) => right.links - left.links);
  return [...grouped,...perLink.values()];
}

/** `backupOnly`: every problem is at a backup address, none at what visitors use now. */
export function groupAlerts(alerts:MonitorAlert[]):{rows:AlertRow[];hidden:number;backupOnly:boolean} {
  const rows = alertRows(alerts);
  return {rows:rows.slice(0,MAX_ALERT_ROWS),hidden:Math.max(0,rows.length - MAX_ALERT_ROWS),backupOnly:rows.length > 0 && rows.every(row => row.backup)};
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
 * Opens the alert window when a confirmed problem appears that has not been on screen yet.
 * Problems are told apart like the window's rows. A problem counts as shown only once the
 * window has actually displayed it; while `blocked` (another window is open or an operation is
 * running) it waits, however the monitor's results change meanwhile. More links with a problem
 * already shown only raise its count. An open window follows the current list and closes once
 * it is empty. A problem is forgotten when no link has it unresolved any more, so if it comes
 * back it is shown again.
 */
export function useMonitorAlertPopup({alerts,unresolved,blocked}:{alerts:MonitorAlert[];unresolved:MonitorAlert[];blocked:boolean}) {
  const shownKeys = useRef(new Set<string>());
  const [open,setOpen] = useState(false);
  const keys = useMemo(() => alertRows(alerts).map(row => row.key),[alerts]);
  const live = useMemo(() => new Set([...alertRows(unresolved).map(row => row.key),...keys]),[unresolved,keys]);
  const showing = open && alerts.length > 0;
  useEffect(() => {
    for (const key of [...shownKeys.current]) if (!live.has(key)) shownKeys.current.delete(key);
    if (!keys.length) { setOpen(false); return; }
    if (!open && !blocked && keys.some(key => !shownKeys.current.has(key))) setOpen(true);
  },[keys,live,open,blocked]);
  // Runs after the window is on screen: only now do its problems count as shown.
  useEffect(() => {
    if (!showing) return;
    const fresh = keys.filter(key => !shownKeys.current.has(key));
    if (!fresh.length) return;
    for (const key of fresh) shownKeys.current.add(key);
    requestAttention();
  },[showing,keys]);
  return {shown:showing ? alerts : null,close:() => setOpen(false)};
}

type Props = {alerts:MonitorAlert[];onClose:()=>void;onOpenPools:()=>void;onShowAttention:()=>void};

export default function MonitorAlertDialog({alerts,onClose,onOpenPools,onShowAttention}:Props) {
  const {rows,hidden,backupOnly} = groupAlerts(alerts);
  // A broken 平台地址 is fixed on its page; anything else starts from the list.
  const toPools = rows.some(row => row.part === 'target' && row.poolId);
  return <Dialog title="有短链接现在打不开" onClose={onClose} footer={<>
    <button type="button" className="button ghost" onClick={onClose}>知道了</button>
    <button type="button" className="button primary" data-autofocus onClick={toPools ? onOpenPools : onShowAttention}>{toPools ? '去平台地址' : '查看需关注'}</button>
  </>}>
    <p className="modal-paragraph">{backupOnly
      ? '自动巡检连续两次查到下面这些备用地址打不开。平常访客走的不是这些地址；不过排在前面的地址一旦出问题，能换上去的地址就少了。'
      : '自动巡检连续两次查到下面的问题，访客现在点这些短链接会打不开或去错地方。'}</p>
    <ul className="monitor-alert-list">
      {rows.map(row => <li key={row.key}>{row.text}{row.part === 'target' && (row.backup ? ` · 涉及 ${row.links} 条短链接，平常访客不走这个地址` : ` · 影响 ${row.links} 条短链接`)}</li>)}
    </ul>
    {hidden > 0 && <p className="monitor-alert-more">另有 {hidden} 个问题没有列出。在短链接列表里点「只看需关注」，可以找到所有出问题的短链接。</p>}
  </Dialog>;
}
