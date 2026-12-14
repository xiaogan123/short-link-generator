// Acceptance tests for the patrol's confirmation, alert window and retries.
// Every scenario runs the real App (or the real monitor hook with the real alert
// window hook); backend answers arrive one after another on fake timers.
import {act,cleanup,fireEvent,render,renderHook,screen,within} from '@testing-library/react';
import {afterEach,beforeEach,expect,it,vi} from 'vitest';
import App from './App';
import {useMonitorAlertPopup} from './MonitorAlert';
import {CONFIRM_RETRY_MS,MONITOR_INTERVAL_MS,UNKNOWN_RETRY_MS,useRedirectMonitor} from './useRedirectMonitor';
import type {RedirectCheck,RedirectTargetCheck,State} from './types';

const m=vi.hoisted(()=>({mode:'fail' as 'fail'|'pass'|'unknown'|'backup',calls:[] as {slug:string;fresh:boolean}[]}));
const windowApi=vi.hoisted(()=>({requestUserAttention:vi.fn(async(_kind:unknown)=>{})}));
vi.mock('@tauri-apps/api/window',()=>({
  UserAttentionType:{Critical:1,Informational:2},
  getCurrentWindow:()=>({requestUserAttention:windowApi.requestUserAttention}),
}));
/** Each patrol answer takes this long to arrive. */
const APP_DELAY=1_600;
vi.mock('./bridge',()=>({
  preview:false,
  errorMessage:(error:unknown)=>error instanceof Error?error.message:String(error),
  dispatch:async(action:string,payload?:{slug?:string;fresh?:boolean})=>{
    if(action==='get_state')return {accounts:[{id:'a',label:'示例账户',zoneCount:1,checkedAt:null,hasResources:true,needsSelftestKey:false}],
      domains:[{id:'d',accountId:'a',zoneId:'z',host:'go.example.com',prefix:'r',routeId:'route'}],
      links:[...['one','two','three'].map(slug=>({domainId:'d',slug,poolId:'pool1',code:'Code1',cnUrl:'https://mirror.example/join?code=Code1',defaultUrl:'https://www.example.org/join?code=Code1',updated:'2026-12-01T00:00:00Z'})),
        {domainId:'d',slug:'manual',cnUrl:'https://example.com/zh',defaultUrl:'https://example.org/en',updated:'2026-12-01T00:00:00Z'}],
      pools:[{id:'pool1',name:'示例平台',official:{prefix:'https://www.example.org/join?code=',suffix:''},candidates:[
        {id:'c1',prefix:'https://mirror.example/join?code=',suffix:'',enabled:true},{id:'c2',prefix:'https://backup.example/join?code=',suffix:'',enabled:true}],updated:'2026-12-01T00:00:00Z',accountIds:['a']}],
      pendingOperations:[],pendingActions:[]};
    if(action==='check_update')return {status:'unavailable'};
    if(action==='check_link_redirect'){
      m.calls.push({slug:payload?.slug||'',fresh:payload?.fresh===true});
      const mode=m.mode;
      await new Promise(resolve=>setTimeout(resolve,APP_DELAY));
      const checkedAt=new Date().toISOString();
      const official:RedirectTargetCheck={role:'official',label:'官网链接',host:'www.example.org',status:'passed',reason:'http_success',message:'官网链接 www.example.org 能正常打开。',dnsMode:'system',primary:true};
      const mirror:RedirectTargetCheck={role:'mainland',label:'大陆访问地址',host:'mirror.example',status:'passed',reason:'http_success',message:'ok',dnsMode:'mainland',primary:true};
      const backup:RedirectTargetCheck={role:'mainland',label:'大陆访问地址',host:'backup.example',status:'passed',reason:'http_success',message:'ok',dnsMode:'mainland',primary:false};
      if(payload?.slug==='manual'||mode==='pass')return {status:'passed',message:'没有发现问题',reason:'location_match',checkedAt,dnsMode:'system',part:null,
        targets:[official,mirror,backup],poolId:null,poolName:null} satisfies RedirectCheck;
      if(mode==='unknown')return {status:'unknown',message:'这次没查成，过一会儿会再查。',reason:'network_error',checkedAt,dnsMode:'system',part:null,targets:[],poolId:null,poolName:null} satisfies RedirectCheck;
      const message='大陆访问地址的域名已经解析不出来了。';
      const failed=mode==='backup'?[official,mirror,{...backup,status:'failed',reason:'dns_unresolvable',message}]:[official,{...mirror,status:'failed',reason:'dns_unresolvable',message},backup];
      return {status:'failed',message,reason:'dns_unresolvable',checkedAt,dnsMode:'system',part:'target',poolId:'pool1',poolName:'示例平台',targets:failed as RedirectTargetCheck[]} satisfies RedirectCheck;
    }
    if(action==='check_pool_health')return {poolId:'pool1',accounts:[]};
    throw new Error(`Unexpected action: ${action}`);
  },
}));

let t0=0;
// The patrol looks for due work once a minute, so a round starts up to a minute after it is due.
beforeEach(()=>{
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-14T00:00:00Z'));
  t0=Date.now();
  localStorage.clear();
  m.mode='fail';m.calls=[];
  Object.defineProperty(HTMLElement.prototype,'scrollIntoView',{configurable:true,value:vi.fn()});
  vi.spyOn(HTMLElement.prototype,'getClientRects').mockImplementation(function(this:HTMLElement){return (this.hidden||getComputedStyle(this).display==='none'?[]:[new DOMRect(12,12,120,32)]) as unknown as DOMRectList;});
});
afterEach(()=>{delete (HTMLElement.prototype as unknown as Record<string,unknown>).scrollIntoView;cleanup();vi.useRealTimers();vi.restoreAllMocks();windowApi.requestUserAttention.mockClear();localStorage.clear();});
const advance=async(ms:number)=>{await act(async()=>{await vi.advanceTimersByTimeAsync(ms);});};
/** Advances to `ms` after the test started. */
const until=async(ms:number)=>advance(Math.max(0,t0+ms-Date.now()));
const alertDialog=()=>screen.queryByRole('dialog',{name:'有短链接现在打不开'});
const HOUR=60*60_000;

// Round from t≈0: one 0–1.6 s, two 1.85–3.45 s, three 3.7–5.3 s, manual 5.55–7.15 s.
// Rechecks: one at 61.6 s (answer 63.2 s), two at 63.45 s (65.05 s), three at 65.3 s (66.9 s).
async function startApp() {
  await act(async()=>{render(<App/>);});
  await advance(0);
  fireEvent.click(screen.getByRole('checkbox',{name:/未开启/}));
  await advance(0);
}

it('A3: one mirror broken for three links opens one window and pokes the Dock once, also when closed after the first link',async()=>{
  await startApp();
  await until(63_300);
  expect(alertDialog()?.textContent).toContain('影响 1 条短链接');
  fireEvent.click(within(alertDialog()!).getByRole('button',{name:'知道了'}));
  await until(70_000);
  // The other two links were confirmed with the same cause: no second or third window.
  expect(alertDialog()).toBeNull();
  expect(screen.getByText('自动巡检：3 条短链接的目标地址打不开')).toBeTruthy();
  await vi.dynamicImportSettled();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
  // The next round still fails the same way: still quiet.
  fireEvent.click(screen.getByRole('button',{name:/立即巡检/}));
  await until(85_000);
  expect(alertDialog()).toBeNull();
  await vi.dynamicImportSettled();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
});

it('A3: a window left open counts the links up in place instead of reopening',async()=>{
  await startApp();
  await until(63_300);
  const dialog=alertDialog()!;
  expect(within(dialog).getAllByRole('listitem').map(item=>item.textContent)).toEqual(['示例平台 的大陆访问地址 mirror.example 域名已经解析不出来 · 影响 1 条短链接']);
  await until(65_100);
  expect(alertDialog()).toBe(dialog);
  expect(dialog.textContent).toContain('影响 2 条短链接');
  await until(70_000);
  expect(alertDialog()).toBe(dialog);
  expect(within(dialog).getAllByRole('listitem').map(item=>item.textContent)).toEqual(['示例平台 的大陆访问地址 mirror.example 域名已经解析不出来 · 影响 3 条短链接']);
  await vi.dynamicImportSettled();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
});

it('A2: a failure confirmed behind an editing window is still shown after a round that could not check it',async()=>{
  await startApp();
  fireEvent.click(screen.getAllByRole('button',{name:'新建链接'})[0]);
  const editor=screen.getByRole('dialog',{name:'创建短链接'});
  await until(70_000);
  expect(screen.getByText('自动巡检：3 条短链接的目标地址打不开')).toBeTruthy();
  expect(alertDialog()).toBeNull();
  // The next round cannot reach anything; nothing is failing "now" any more.
  m.mode='unknown';
  await until(12*HOUR+150_000);
  expect(screen.getByText(/3 条异常待确认恢复/)).toBeTruthy();
  fireEvent.click(within(editor).getByRole('button',{name:'取消'}));
  await advance(0);
  expect(alertDialog()).toBeNull();
  // The short retry finds the mirror still broken: the window it never showed opens now.
  m.mode='fail';
  await until(12*HOUR+150_000+UNKNOWN_RETRY_MS[0]);
  expect(alertDialog()?.textContent).toContain('影响 3 条短链接');
  await vi.dynamicImportSettled();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
});

it('A2: a window left open closes by itself once the links pass again',async()=>{
  await startApp();
  await until(70_000);
  expect(alertDialog()).toBeTruthy();
  m.mode='pass';
  await until(12*HOUR+150_000);
  expect(alertDialog()).toBeNull();
  expect(screen.queryByText(/目标地址打不开/)).toBeNull();
  expect(within(screen.getByRole('row',{name:'https://go.example.com/r/one'})).getByText('未发现问题')).toBeTruthy();
});

it('B1: a broken backup mirror is named as one visitors are not using now',async()=>{
  m.mode='backup';
  await startApp();
  await until(70_000);
  const dialog=alertDialog()!;
  expect(within(dialog).getAllByRole('listitem').map(item=>item.textContent)).toEqual(['示例平台 的备用大陆访问地址 backup.example 域名已经解析不出来 · 涉及 3 条短链接，平常访客不走这个地址']);
  expect(dialog.textContent).toContain('平常访客走的不是这些地址');
  expect(dialog.textContent).not.toContain('访客现在点这些短链接会打不开');
});

it('B5: rechecks and the manual run ask for fresh results; the scheduled round does not',async()=>{
  await startApp();
  await until(70_000);
  const firstRound=m.calls.slice(0,4);
  expect(firstRound.map(call=>call.slug)).toEqual(['one','two','three','manual']);
  expect(firstRound.every(call=>!call.fresh)).toBe(true);
  expect(m.calls.slice(4)).toEqual([{slug:'one',fresh:true},{slug:'two',fresh:true},{slug:'three',fresh:true}]);
  fireEvent.click(within(alertDialog()!).getByRole('button',{name:'知道了'}));
  fireEvent.click(screen.getByRole('button',{name:/立即巡检/}));
  await until(80_000);
  expect(m.calls.slice(7)).toEqual(['one','two','three','manual'].map(slug=>({slug,fresh:true})));
  await until(12*HOUR+180_000);
  expect(m.calls.slice(11).map(call=>call.fresh)).toEqual([false,false,false,false]);
});

// ---- The monitor hook with the real alert window hook (same mocked bridge: not the preview) ----

const HOOK_DELAY=1_000;
const link={domainId:'d',slug:'a',cnUrl:'https://example.com/a',defaultUrl:'https://example.org/b',updated:'u'};
const data:State={accounts:[],domains:[{id:'d',accountId:'a',zoneId:'z',host:'go.example.com',prefix:'r',routeId:'route'}],links:[link],pools:[],pendingOperations:[],pendingActions:[]};
/** Each step: 'passed', 'unknown', 'throw', 'redirect', or a target failure reason (its host is `<reason>.example.com`). */
function startHook(queue:string[],blocked=false) {
  localStorage.setItem('redirect-monitor-enabled','true');
  const check=vi.fn(async(_domainId:string,_slug:string,_fresh?:boolean):Promise<RedirectCheck>=>{
    const step=queue.shift()||'passed';
    await new Promise(resolve=>setTimeout(resolve,HOOK_DELAY));
    if(step==='throw')throw new Error('调用失败');
    const status=step==='passed'||step==='unknown'?step:'failed';
    const part=step==='redirect'?'redirect':status==='failed'?'target':null;
    const targets:RedirectTargetCheck[]=part==='target'?[{role:'mainland',host:`${step}.example.com`,reason:step,label:'大陆访问地址',status:'failed',message:step,dnsMode:'mainland'}]:[];
    return {status,part,message:step,dnsMode:'system',reason:step,checkedAt:new Date().toISOString(),targets};
  });
  const hook=renderHook(p=>{
    const monitor=useRedirectMonitor({ready:true,paused:false,state:data,check});
    const popup=useMonitorAlertPopup({alerts:monitor.alerts,unresolved:monitor.unresolved,blocked:p.blocked});
    return {monitor,popup};
  },{initialProps:{blocked}});
  return {...hook,check};
}
const phase=(result:{current:{monitor:ReturnType<typeof useRedirectMonitor>}})=>result.current.monitor.getRecord(link)?.phase;

it('A1: a different problem on the recheck is a first sighting, not a confirmation',async()=>{
  const {result,check}=startHook(['redirect','dns_unresolvable','unknown','http_missing','http_missing']);
  await until(1_000);
  expect(phase(result)).toBe('pending');
  // Recheck at 61 s: the redirect is fine now, a target fails for the first time.
  await until(62_000);
  expect(check).toHaveBeenCalledTimes(2);
  expect(phase(result)).toBe('pending');
  expect(result.current.monitor.summary.alert).toBe(0);
  expect(result.current.popup.shown).toBeNull();
  // Could not check: the queued recheck stays.
  act(()=>result.current.monitor.runNow());
  await until(63_000);
  expect(phase(result)).toBe('pending');
  // Yet another problem: again only a first sighting.
  act(()=>result.current.monitor.runNow());
  await until(64_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('pending');
  expect(result.current.monitor.summary.alert).toBe(0);
  expect(result.current.popup.shown).toBeNull();
  // Seen again a minute after its first sighting: now it is confirmed and shown.
  await until(125_000);
  expect(check).toHaveBeenCalledTimes(5);
  expect(phase(result)).toBe('alert');
  expect(result.current.popup.shown?.[0].faults.map(fault=>fault.issue?.host)).toEqual(['http_missing.example.com']);
});

it('A1: after a confirmed problem recovers, a new problem at another address needs its own recheck and opens the window again',async()=>{
  const {result,check}=startHook(['dns_unresolvable','dns_unresolvable','http_missing','http_missing']);
  await until(62_000);
  expect(result.current.popup.shown).toHaveLength(1);
  act(()=>result.current.popup.close());
  await until(62_000+MONITOR_INTERVAL_MS);
  expect(check).toHaveBeenCalledTimes(3);
  expect(phase(result)).toBe('pending');
  expect(result.current.monitor.alerts).toHaveLength(0);
  expect(result.current.popup.shown).toBeNull();
  await until(62_000+MONITOR_INTERVAL_MS+61_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('alert');
  expect(result.current.popup.shown?.[0].faults[0].issue?.host).toBe('http_missing.example.com');
});

it('A1: a failure from before a 13-hour sleep is not counted as the first of two',async()=>{
  const {result,check}=startHook(['dns_unresolvable','dns_unresolvable','dns_unresolvable','dns_unresolvable']);
  await until(1_000);
  expect(phase(result)).toBe('pending');
  vi.setSystemTime(Date.now()+13*HOUR);
  act(()=>window.dispatchEvent(new Event('focus')));
  // The recheck and the overdue round both run, and both are first sightings again.
  await advance(3_000);
  expect(check).toHaveBeenCalledTimes(3);
  expect(phase(result)).toBe('pending');
  expect(result.current.popup.shown).toBeNull();
  await advance(60_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('alert');
  expect(result.current.popup.shown).toHaveLength(1);
});

it('A1: a manual run seconds before the recheck neither confirms early nor pushes the recheck back',async()=>{
  const {result,check}=startHook(['dns_unresolvable','dns_unresolvable','dns_unresolvable']);
  await until(50_000);
  act(()=>result.current.monitor.runNow());
  await until(52_000);
  expect(check).toHaveBeenCalledTimes(2);
  expect(phase(result)).toBe('pending');
  expect(result.current.popup.shown).toBeNull();
  // Due a minute after the first answer (1 s), answered at 62 s.
  await until(62_500);
  expect(check).toHaveBeenCalledTimes(3);
  expect(result.current.popup.shown).toHaveLength(1);
});

it('A2: a confirmed failure waiting behind another window survives a round that could not check it',async()=>{
  const {result,rerender}=startHook(['dns_unresolvable','dns_unresolvable','unknown','dns_unresolvable'],true);
  await until(62_000);
  expect(result.current.monitor.alerts).toHaveLength(1);
  expect(result.current.popup.shown).toBeNull();
  await until(62_000+MONITOR_INTERVAL_MS);
  expect(result.current.monitor.alerts).toHaveLength(0);
  expect(result.current.monitor.summary.unresolved).toBe(1);
  rerender({blocked:false});
  expect(result.current.popup.shown).toBeNull();
  // Retried five minutes later and still broken: shown now.
  await until(62_000+MONITOR_INTERVAL_MS+UNKNOWN_RETRY_MS[0]+2_000);
  expect(result.current.monitor.alerts).toHaveLength(1);
  expect(result.current.popup.shown).toHaveLength(1);
});

it('A2: a recovered link leaves the open window, which then closes',async()=>{
  const {result}=startHook(['dns_unresolvable','dns_unresolvable','passed']);
  await until(62_000);
  expect(result.current.popup.shown).toHaveLength(1);
  await until(62_000+MONITOR_INTERVAL_MS);
  expect(result.current.monitor.alerts).toHaveLength(0);
  expect(result.current.popup.shown).toBeNull();
});

it('A4: a regular check that could not finish is retried after 5, 15 and 60 minutes, then waits for the next round',async()=>{
  const {result,check}=startHook(['unknown','unknown','unknown','unknown']);
  await until(1_000);
  expect(phase(result)).toBe('attention');
  let at=1_000;
  for(const [index,wait] of UNKNOWN_RETRY_MS.entries()){
    await until(at+wait-1_000);
    expect(check).toHaveBeenCalledTimes(index+1);
    await until(at+wait+1_000);
    expect(check).toHaveBeenCalledTimes(index+2);
    at+=wait+1_000;
  }
  // Three retries, then nothing until the next round.
  await until(MONITOR_INTERVAL_MS-60_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('attention');
});

it('A4: back online, a check that could not finish is retried right away and its failure confirmed a minute later',async()=>{
  const {result,check}=startHook(['unknown','dns_unresolvable','dns_unresolvable']);
  await until(1_000);
  expect(phase(result)).toBe('attention');
  act(()=>window.dispatchEvent(new Event('online')));
  await until(2_500);
  expect(check).toHaveBeenCalledTimes(2);
  expect(phase(result)).toBe('pending');
  await until(63_500);
  expect(check).toHaveBeenCalledTimes(3);
  expect(phase(result)).toBe('alert');
  expect(result.current.popup.shown).toHaveLength(1);
});

it('A4: a recheck that could not finish is tried again after 1, 3 and 10 minutes and still confirms the same problem a quarter hour later',async()=>{
  const {result,check}=startHook(['dns_unresolvable','unknown','throw','unknown','dns_unresolvable']);
  await until(62_000);
  expect(check).toHaveBeenCalledTimes(2);
  expect(phase(result)).toBe('pending');
  await until(62_000+CONFIRM_RETRY_MS[0]+1_000);
  expect(check).toHaveBeenCalledTimes(3);
  expect(phase(result)).toBe('pending');
  await until(124_000+CONFIRM_RETRY_MS[1]+1_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('pending');
  expect(result.current.popup.shown).toBeNull();
  await until(305_000+CONFIRM_RETRY_MS[2]+1_000);
  expect(check).toHaveBeenCalledTimes(5);
  // More than ten minutes after the first sighting, yet the same problem kept being rechecked.
  expect(phase(result)).toBe('alert');
  expect(result.current.popup.shown).toHaveLength(1);
});

it('A4: a round run while a recheck is being retried still counts the same problem as its second sighting',async()=>{
  const {result,check}=startHook(['dns_unresolvable','unknown','unknown','unknown','dns_unresolvable']);
  // Rechecks at 61 s, 123 s and 304 s could not finish; the next one is due ten minutes later.
  await until(400_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('pending');
  // More than ten minutes after the first sighting, a manual round finds the same problem.
  await until(700_000);
  act(()=>result.current.monitor.runNow());
  await until(702_000);
  expect(check).toHaveBeenCalledTimes(5);
  expect(phase(result)).toBe('alert');
});

it('A4: after five rechecks that could not finish it gives up and the link stays 需关注',async()=>{
  const {result,check}=startHook(['dns_unresolvable','unknown','unknown','unknown','unknown','unknown','unknown','dns_unresolvable']);
  await until(62_000);
  const waits=[CONFIRM_RETRY_MS[0],CONFIRM_RETRY_MS[1],CONFIRM_RETRY_MS[2],CONFIRM_RETRY_MS[2],CONFIRM_RETRY_MS[2]];
  let at=62_000;
  for(const wait of waits){at+=wait+1_000;await until(at);}
  expect(check).toHaveBeenCalledTimes(7);
  expect(phase(result)).toBe('attention');
  await until(at+2*HOUR);
  expect(check).toHaveBeenCalledTimes(7);
  expect(result.current.popup.shown).toBeNull();
});

it('A4: turning the patrol off or removing the link drops queued retries',async()=>{
  const first=startHook(['unknown']);
  await until(1_000);
  act(()=>first.result.current.monitor.setEnabled(false));
  await until(2*HOUR);
  expect(first.check).toHaveBeenCalledTimes(1);
  first.unmount();
  const second=startHook(['unknown']);
  await until(2*HOUR+1_000);
  second.unmount();
  await until(4*HOUR);
  expect(second.check).toHaveBeenCalledTimes(1);
});

it('A5: a completion saved by 0.1.29 does not postpone the first round that opens the targets',async()=>{
  localStorage.setItem('redirect-monitor-enabled-completed-at',new Date(Date.now()-HOUR).toISOString());
  const {result,check}=startHook(['passed']);
  await until(1_500);
  expect(check).toHaveBeenCalledTimes(1);
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at')).toBeNull();
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at-v2')).not.toBeNull();
  expect(localStorage.getItem('redirect-monitor-enabled')).toBe('true');
  expect(result.current.monitor.resultStatus).toBe('healthy');
});

it('B5: rechecks and manual runs skip the success cache; scheduled rounds and retries do not',async()=>{
  const {result,check}=startHook(['unknown','dns_unresolvable','dns_unresolvable','passed']);
  const fresh=()=>check.mock.calls.map(call=>call[2]===true);
  await until(1_000);
  await until(1_000+UNKNOWN_RETRY_MS[0]+1_000);
  await until(1_000+UNKNOWN_RETRY_MS[0]+62_000);
  expect(fresh()).toEqual([false,false,true]);
  act(()=>result.current.monitor.runNow());
  await until(1_000+UNKNOWN_RETRY_MS[0]+64_000);
  expect(fresh()).toEqual([false,false,true,true]);
});
