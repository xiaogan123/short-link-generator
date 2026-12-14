// Acceptance tests for the patrol's confirmation, alert window and retries.
// Every scenario runs the real App (or the real monitor hook with the real alert
// window hook); backend answers arrive one after another on fake timers.
import {act,cleanup,fireEvent,render,renderHook,screen,within} from '@testing-library/react';
import {afterEach,beforeEach,expect,it,vi} from 'vitest';
import App from './App';
import {groupAlerts,useMonitorAlertPopup} from './MonitorAlert';
import rustReports from './__fixtures__/monitor-rust-reports.json';
import officialReports from './__fixtures__/monitor-rust-reports-official.json';
import {CONFIRM_RETRY_MS,MONITOR_INTERVAL_MS,UNKNOWN_RETRY_MS,useRedirectMonitor,type MonitorAlert} from './useRedirectMonitor';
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
// Reports are shaped like the backend's: every target of the link is listed with its own
// verdict, a stable `id` and `primary`, and `redirectStatus` is set; the summary fields follow
// the backend's rule (a failed redirect decides alone, then any failed target, then unknown).

const HOOK_DELAY=1_000;
const pool={id:'pool1',name:'示例平台',official:{prefix:'https://www.example.org/join?code=',suffix:''},candidates:[
  {id:'c1',prefix:'https://mirror.example/join?code=',suffix:'',enabled:true},{id:'c2',prefix:'https://backup.example/join?code=',suffix:'',enabled:true}],updated:'u',accountIds:['a']};
const link={domainId:'d',slug:'a',cnUrl:'',defaultUrl:'',updated:'u',poolId:'pool1',code:'Code1'};
const other={...link,slug:'b'};
const data:State={accounts:[],domains:[{id:'d',accountId:'a',zoneId:'z',host:'go.example.com',prefix:'r',routeId:'route'}],links:[link],pools:[pool],pendingOperations:[],pendingActions:[]};
const outcome={ok:['passed','http_success'],miss:['failed','http_missing'],'5xx':['failed','http_server_error'],dns:['failed','dns_unresolvable'],timeout:['unknown','request_timeout']} as const;
type Outcome=keyof typeof outcome;
/** `primary/backup` outcomes (`dns` alone = backup ok), or 'redirect' (the redirect fails, targets not opened). */
function linkReport(step:string,legacy=false):RedirectCheck {
  const checkedAt=new Date().toISOString();
  if(step==='redirect')return {status:'failed',part:'redirect',reason:'location_mismatch',message:'短链接跳到了别的地址',dnsMode:'system',checkedAt,targets:[],poolId:'pool1',poolName:'示例平台',
    ...(legacy?{}:{redirectStatus:'failed',redirectReason:'location_mismatch'})};
  const [p,b='ok']=step.split('/') as [Outcome,Outcome?];
  const target=(id:string,role:'official'|'mainland',host:string,primary:boolean,label:string,which:Outcome):RedirectTargetCheck=>({
    ...(legacy?{}:{id}),role,host,primary,label,status:outcome[which][0],reason:outcome[which][1],message:`${label} ${host} ${outcome[which][1]}`,dnsMode:role==='mainland'?'mainland':'system'});
  const targets=[target('official','official','www.example.org',true,'官网链接','ok'),target('candidate:c1','mainland','mirror.example',true,'大陆访问地址 1',p),target('candidate:c2','mainland','backup.example',false,'大陆访问地址 2',b??'ok')];
  const top=targets.find(t=>t.status==='failed'&&t.primary)??targets.find(t=>t.status==='failed')??targets.find(t=>t.status==='unknown');
  return {status:top?.status??'passed',part:top?'target':null,reason:top?.reason??'location_match',message:top?.message??'没有发现问题',dnsMode:'system',checkedAt,targets,poolId:'pool1',poolName:'示例平台',
    ...(legacy?{}:{redirectStatus:'passed',redirectReason:'location_match'})};
}
type Step=string|RedirectCheck|(()=>Promise<RedirectCheck>);
/** Each step: a `linkReport` step, 'throw', 'busy', a ready report, or a function; later calls pass. */
function startHook(steps:Step[],{blocked=false,state=data,legacy=false}:{blocked?:boolean;state?:State;legacy?:boolean}={}) {
  localStorage.setItem('redirect-monitor-enabled','true');
  const check=vi.fn(async(_domainId:string,_slug:string,_fresh?:boolean):Promise<RedirectCheck>=>{
    const step=steps.shift()??'ok';
    if(typeof step==='function')return step();
    await new Promise(resolve=>setTimeout(resolve,HOOK_DELAY));
    if(step==='throw')throw new Error('调用失败');
    if(step==='busy')return {status:'unknown',reason:'busy',message:'忙',dnsMode:'system',checkedAt:new Date().toISOString()};
    return typeof step==='string'?linkReport(step,legacy):{...step,checkedAt:new Date().toISOString()};
  });
  const hook=renderHook(p=>{
    const monitor=useRedirectMonitor({ready:true,paused:false,state:p.state,check});
    const popup=useMonitorAlertPopup({alerts:monitor.alerts,unresolved:monitor.unresolved,blocked:p.blocked});
    return {monitor,popup};
  },{initialProps:{blocked,state}});
  return {...hook,check};
}
const phase=(result:{current:{monitor:ReturnType<typeof useRedirectMonitor>}},item=link)=>result.current.monitor.getRecord(item)?.phase;
const shownHosts=(result:{current:{popup:{shown:MonitorAlert[]|null}}})=>result.current.popup.shown?.flatMap(alert=>alert.faults.map(fault=>fault.issue?.host??fault.part))??null;

it('A1: a problem at another place on the recheck is a first sighting, not a confirmation',async()=>{
  const {result,check}=startHook(['redirect','dns','timeout','ok/miss','ok/miss']);
  await until(1_000);
  expect(phase(result)).toBe('pending');
  // Recheck at 61 s: the redirect is fine now, the primary mirror fails for the first time.
  await until(62_000);
  expect(check).toHaveBeenCalledTimes(2);
  expect(phase(result)).toBe('pending');
  expect(result.current.monitor.summary.alert).toBe(0);
  expect(result.current.popup.shown).toBeNull();
  // Could not check the mirror: it stays waiting for its recheck.
  act(()=>result.current.monitor.runNow());
  await until(63_000);
  expect(phase(result)).toBe('pending');
  // The mirror opens now (recovered), the backup fails for the first time.
  act(()=>result.current.monitor.runNow());
  await until(64_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('pending');
  expect(result.current.monitor.getRecord(link)?.faults?.map(fault=>fault.signature)).toEqual(['target:candidate:c2']);
  expect(result.current.popup.shown).toBeNull();
  // The backup seen again a minute after its first sighting: confirmed and shown.
  await until(125_000);
  expect(check).toHaveBeenCalledTimes(5);
  expect(phase(result)).toBe('alert');
  expect(shownHosts(result)).toEqual(['backup.example']);
});

it('A1: after a confirmed problem recovers, a new problem at another address needs its own recheck and opens the window again',async()=>{
  const {result,check}=startHook(['dns','dns','ok/miss','ok/miss']);
  await until(62_000);
  expect(shownHosts(result)).toEqual(['mirror.example']);
  act(()=>result.current.popup.close());
  await until(62_000+MONITOR_INTERVAL_MS);
  expect(check).toHaveBeenCalledTimes(3);
  expect(phase(result)).toBe('pending');
  expect(result.current.monitor.alerts).toHaveLength(0);
  expect(result.current.popup.shown).toBeNull();
  await until(62_000+MONITOR_INTERVAL_MS+61_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('alert');
  expect(shownHosts(result)).toEqual(['backup.example']);
});

it('A1/G1: one address answering 404 and 5xx by turns is confirmed on the second check and not rechecked every minute',async()=>{
  const steps=Array.from({length:200},(_,index)=>index%2?'5xx':'miss');
  const {result,check}=startHook(steps);
  await until(62_000);
  expect(check).toHaveBeenCalledTimes(2);
  expect(phase(result)).toBe('alert');
  expect(groupAlerts(result.current.popup.shown!).rows.map(row=>row.text)).toEqual(['示例平台 的大陆访问地址 1 mirror.example 网站服务器报错']);
  act(()=>result.current.popup.close());
  await until(2*HOUR);
  expect(check).toHaveBeenCalledTimes(2);
  // The next round finds it 404 again: still the same problem, still confirmed, no second window.
  await until(MONITOR_INTERVAL_MS+3*60_000);
  expect(check).toHaveBeenCalledTimes(3);
  expect(phase(result)).toBe('alert');
  expect(result.current.popup.shown).toBeNull();
});

it('A1: a failure from before a 13-hour sleep is not counted as the first of two',async()=>{
  const {result,check}=startHook(['dns','dns','dns','dns']);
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

it('A4/G1: a recheck that could not finish, then a 13-hour sleep: the failure after waking is a first sighting',async()=>{
  const {result,check}=startHook(['miss','timeout','miss','busy','miss']);
  await until(62_000);
  expect(phase(result)).toBe('pending');
  vi.setSystemTime(Date.now()+13*HOUR);
  act(()=>window.dispatchEvent(new Event('focus')));
  await advance(3_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('pending');
  expect(result.current.popup.shown).toBeNull();
});

it('A1: a manual run seconds before the recheck neither confirms early nor pushes the recheck back',async()=>{
  const {result,check}=startHook(['dns','dns','dns']);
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
  const {result,rerender}=startHook(['dns','dns','timeout','dns'],{blocked:true});
  await until(62_000);
  expect(result.current.monitor.alerts).toHaveLength(1);
  expect(result.current.popup.shown).toBeNull();
  await until(62_000+MONITOR_INTERVAL_MS);
  expect(result.current.monitor.alerts).toHaveLength(0);
  expect(result.current.monitor.summary.unresolved).toBe(1);
  rerender({blocked:false,state:data});
  expect(result.current.popup.shown).toBeNull();
  // Retried five minutes later and still broken: shown now.
  await until(62_000+MONITOR_INTERVAL_MS+UNKNOWN_RETRY_MS[0]+2_000);
  expect(result.current.monitor.alerts).toHaveLength(1);
  expect(result.current.popup.shown).toHaveLength(1);
});

it('A2: a recovered link leaves the open window, which then closes',async()=>{
  const {result}=startHook(['dns','dns','ok']);
  await until(62_000);
  expect(result.current.popup.shown).toHaveLength(1);
  await until(62_000+MONITOR_INTERVAL_MS);
  expect(result.current.monitor.alerts).toHaveLength(0);
  expect(result.current.popup.shown).toBeNull();
});

it('A4: a regular check that could not finish is retried after 5, 15 and 60 minutes, then waits for the next round',async()=>{
  const {result,check}=startHook(['timeout','timeout','timeout','timeout']);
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

it('A4/G1: a backup that cannot be checked is retried even though the primary fails definitely',async()=>{
  const {result,check}=startHook(['ok/timeout','dns/timeout','dns/timeout','ok/ok']);
  await until(1_000);
  expect(phase(result)).toBe('attention');
  // The 5-minute retry finds the primary failing for the first time, the backup still unanswered.
  await until(UNKNOWN_RETRY_MS[0]+2_000);
  expect(check).toHaveBeenCalledTimes(2);
  expect(phase(result)).toBe('pending');
  // The recheck confirms the primary; the backup's retry is still queued and runs (15 minutes on).
  await until(UNKNOWN_RETRY_MS[0]+63_000);
  expect(check).toHaveBeenCalledTimes(3);
  expect(phase(result)).toBe('alert');
  await until(UNKNOWN_RETRY_MS[0]+63_000+UNKNOWN_RETRY_MS[1]+2_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('healthy');
});

it('A4: back online, a check that could not finish is retried right away and its failure confirmed a minute later',async()=>{
  const {result,check}=startHook(['timeout','dns','dns']);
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
  const {result,check}=startHook(['dns','timeout','throw','timeout','dns']);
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
  const {result,check}=startHook(['dns','timeout','timeout','timeout','dns']);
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
  const {result,check}=startHook(['dns','timeout','timeout','timeout','timeout','timeout','timeout','dns']);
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

it('A4: turning the patrol off drops queued retries',async()=>{
  const first=startHook(['timeout']);
  await until(1_000);
  act(()=>first.result.current.monitor.setEnabled(false));
  await until(2*HOUR);
  expect(first.check).toHaveBeenCalledTimes(1);
  first.unmount();
  expect(vi.getTimerCount()).toBe(0);
});

it('G3: deleting a link and editing another drops their queued recheck and retry; only the edited one is checked again',async()=>{
  const state={...data,links:[link,other]};
  const {result,rerender,check,unmount}=startHook([
    // a: fails (recheck queued); b: cannot be checked (retry queued)
    'dns','timeout',
    // b after its edit
    'ok',
  ],{state});
  await until(2_500);
  expect(phase(result,link)).toBe('pending');
  expect(phase(result,other)).toBe('attention');
  const edited={...other,updated:'v2'};
  rerender({blocked:false,state:{...data,links:[edited]}});
  await until(5_000);
  // Nothing of the old link and identity is left waiting: next is the regular round.
  expect(Date.parse(result.current.monitor.nextCheckAt!)-Date.now()).toBeGreaterThan(11*HOUR);
  await until(3*HOUR);
  expect(check.mock.calls.map(call=>call[1])).toEqual(['a','b','b']);
  expect(phase(result,edited)).toBe('healthy');
  expect(result.current.monitor.getRecord(link)).toBeNull();
  unmount();
  expect(vi.getTimerCount()).toBe(0);
});

it('G1: a failed call keeps the 平台地址 of a shown problem, so the retry does not open the window again',async()=>{
  const {result,check}=startHook(['dns','dns','throw','dns']);
  await until(62_000);
  expect(result.current.popup.shown).toHaveLength(1);
  act(()=>result.current.popup.close());
  act(()=>result.current.monitor.runNow());
  await until(64_000);
  expect(result.current.monitor.getRecord(link)?.poolId).toBe('pool1');
  await until(64_000+UNKNOWN_RETRY_MS[0]+2_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(phase(result)).toBe('alert');
  expect(result.current.popup.shown).toBeNull();
  await vi.dynamicImportSettled();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
});

it('G1: a problem left out of a full window is shown on its own once the others recover',async()=>{
  const hosts=Array.from({length:7},(_,index)=>`x${index}.example.com`);
  const wide={...pool,candidates:hosts.map((host,index)=>({id:`x${index}`,prefix:`https://${host}/join?code=`,suffix:'',enabled:true}))};
  const report=(failing:(index:number)=>boolean):RedirectCheck=>{
    const targets=hosts.map((host,index):RedirectTargetCheck=>({id:`candidate:x${index}`,role:'mainland',host,primary:index===0,label:`大陆访问地址 ${index+1}`,
      status:failing(index)?'failed':'passed',reason:failing(index)?'http_missing':'http_success',message:'m',dnsMode:'mainland'}));
    return {status:'failed',part:'target',reason:'http_missing',message:'m',dnsMode:'system',checkedAt:'',targets,poolId:'pool1',poolName:'示例平台',redirectStatus:'passed'};
  };
  const all=report(()=>true);
  const {result}=startHook([all,all,report(index=>index===6)],{state:{...data,pools:[wide]}});
  await until(62_000);
  const first=groupAlerts(result.current.popup.shown!);
  expect(first.hidden).toBe(1);
  expect(first.rows.some(row=>row.text.includes('x6.example.com'))).toBe(false);
  act(()=>result.current.popup.close());
  act(()=>result.current.monitor.runNow());
  await until(64_000);
  expect(groupAlerts(result.current.popup.shown!).rows.map(row=>row.text)).toEqual(['示例平台 的备用大陆访问地址 7 x6.example.com 打开后显示页面不存在']);
  await vi.dynamicImportSettled();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(2);
});

it('G1: "立即巡检" during a round held up by a busy backend starts the whole round again, fresh',async()=>{
  const state={...data,links:[link,other]};
  const {result,check}=startHook(['ok','busy','ok','ok'],{state});
  await until(2_500);
  expect(result.current.monitor.waitingForBackend).toBe(true);
  act(()=>result.current.monitor.runNow());
  await until(5_000);
  expect(check.mock.calls.map(call=>[call[1],call[2]===true])).toEqual([['a',false],['b',false],['a',true],['b',true]]);
  expect(result.current.monitor.lastCompletion).not.toBeNull();
});

it('G2: completing an unfinished sync of the 平台地址 checks its links again and clears the old alert',async()=>{
  const syncing={...pool,syncStatus:[{accountId:'a',status:'unsynced',message:'尚未写入此账号'}]};
  const pending:State={...data,pools:[syncing],pendingActions:[{kind:'resume_pool_sync',poolId:'pool1',accountId:null,label:'继续同步'}],pendingOperations:['同步']};
  const missing:RedirectCheck={status:'failed',part:'redirect',reason:'worker_pool_missing',message:'平台地址在云端缺失',dnsMode:'system',checkedAt:'',targets:[],poolId:'pool1',poolName:'示例平台',redirectStatus:'failed',redirectReason:'worker_pool_missing'};
  const {result,rerender,check}=startHook([missing,missing,'ok'],{state:pending});
  await until(62_000);
  expect(result.current.monitor.summary.alert).toBe(1);
  act(()=>result.current.popup.close());
  const done:State={...pending,pools:[{...pool,syncStatus:[{accountId:'a',status:'synced',message:'已同步'}]}],pendingActions:[],pendingOperations:[]};
  rerender({blocked:false,state:done});
  await until(70_000);
  expect(check).toHaveBeenCalledTimes(3);
  expect(result.current.monitor.summary.alert).toBe(0);
  expect(phase(result)).toBe('healthy');
  // The same sync state again does not cause another check.
  rerender({blocked:false,state:done});
  await until(5*60_000);
  expect(check).toHaveBeenCalledTimes(3);
});

it('G2: rechecking a 平台地址 after a save that changed nothing drops the old alert and checks its links',async()=>{
  const missing:RedirectCheck={status:'failed',part:'redirect',reason:'worker_pool_missing',message:'平台地址在云端缺失',dnsMode:'system',checkedAt:'',targets:[],poolId:'pool1',poolName:'示例平台',redirectStatus:'failed',redirectReason:'worker_pool_missing'};
  const {result,check}=startHook([missing,missing,'ok']);
  await until(62_000);
  expect(result.current.monitor.summary.alert).toBe(1);
  act(()=>result.current.monitor.recheckPool('pool1'));
  await until(64_000);
  expect(check).toHaveBeenCalledTimes(3);
  expect(result.current.monitor.summary.alert).toBe(0);
  expect(phase(result)).toBe('healthy');
  expect(result.current.popup.shown).toBeNull();
});

it('A5: a completion saved by 0.1.29 does not postpone the first round that opens the targets',async()=>{
  localStorage.setItem('redirect-monitor-enabled-completed-at',new Date(Date.now()-HOUR).toISOString());
  const {result,check}=startHook(['ok']);
  await until(1_500);
  expect(check).toHaveBeenCalledTimes(1);
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at')).toBeNull();
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at-v2')).not.toBeNull();
  expect(localStorage.getItem('redirect-monitor-enabled')).toBe('true');
  expect(result.current.monitor.resultStatus).toBe('healthy');
});

it('B5: rechecks and manual runs skip the success cache; scheduled rounds and retries do not',async()=>{
  const {result,check}=startHook(['timeout','dns','dns','ok']);
  const fresh=()=>check.mock.calls.map(call=>call[2]===true);
  await until(1_000);
  await until(1_000+UNKNOWN_RETRY_MS[0]+1_000);
  await until(1_000+UNKNOWN_RETRY_MS[0]+62_000);
  expect(fresh()).toEqual([false,false,true]);
  act(()=>result.current.monitor.runNow());
  await until(1_000+UNKNOWN_RETRY_MS[0]+64_000);
  expect(fresh()).toEqual([false,false,true,true]);
});

// ---- Reports the Rust backend actually composed (copied from the reviewer's run). They have no
// target ids or redirect verdict: `withIds` adds them as the current backend sends them. ----

type RustName=keyof typeof rustReports;
const rustState:State={...data,pools:[{...pool,id:'p',name:'P',candidates:[{id:'one',prefix:'https://example.com/start/',suffix:'',enabled:true},{id:'two',prefix:'https://b.example.com/go/',suffix:'',enabled:true}]}],
  links:[{...link,poolId:'p'}]};
const rustLink=rustState.links[0];
const sameHostState:State={...rustState,pools:[{...rustState.pools![0],candidates:[rustState.pools![0].candidates[0],{id:'two',prefix:'https://example.com/other/',suffix:'',enabled:true}]}]};
function rust(name:RustName,ids=true):RedirectCheck {
  const report=structuredClone(rustReports[name]) as RedirectCheck;
  if(!ids)return report;
  return {...report,redirectStatus:'passed',redirectReason:'location_match',
    targets:report.targets!.map(target=>({...target,id:target.role==='official'?'official':target.label.endsWith('1')?'candidate:one':'candidate:two'}))};
}
const rustPhase=(result:{current:{monitor:ReturnType<typeof useRedirectMonitor>}})=>result.current.monitor.getRecord(rustLink)?.phase;

it.each([true,false])('Rust reports (ids %s): the primary recovering while the backup times out is a recovery, so its next failure opens the window again',async ids=>{
  const {result,check}=startHook([rust('a',ids),rust('a',ids),rust('new',ids),rust('a',ids),rust('a',ids)],{state:rustState});
  await until(62_000);
  expect(result.current.popup.shown).toHaveLength(1);
  act(()=>result.current.popup.close());
  act(()=>result.current.monitor.runNow());
  await until(64_000);
  expect(rustPhase(result)).toBe('attention');
  expect(result.current.monitor.summary.unresolved).toBe(0);
  expect(result.current.monitor.unresolved).toHaveLength(0);
  // The backup's retry five minutes on finds the primary broken again: a first sighting...
  await until(64_000+UNKNOWN_RETRY_MS[0]+2_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(rustPhase(result)).toBe('pending');
  // ...confirmed a minute later, and shown again.
  await until(64_000+UNKNOWN_RETRY_MS[0]+64_000);
  expect(check).toHaveBeenCalledTimes(5);
  expect(result.current.popup.shown).toHaveLength(1);
  await vi.dynamicImportSettled();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(2);
});

it.each([true,false])('Rust reports (ids %s): when the primary times out on the recheck its pending failure is retried, not dropped',async ids=>{
  const {result,check}=startHook([rust('ab',ids),rust('b',ids),rust('ab',ids)],{state:rustState});
  await until(62_000);
  expect(check).toHaveBeenCalledTimes(2);
  // The backup is confirmed; the primary waits for its retried recheck.
  expect(groupAlerts(result.current.popup.shown!).backupOnly).toBe(true);
  expect(result.current.monitor.getRecord(rustLink)?.faults?.filter(fault=>!fault.confirmed).map(fault=>fault.issue?.host)).toEqual(['example.com']);
  await until(62_000+CONFIRM_RETRY_MS[0]+2_000);
  expect(check).toHaveBeenCalledTimes(3);
  const {rows,backupOnly}=groupAlerts(result.current.popup.shown!);
  expect(backupOnly).toBe(false);
  expect(rows.map(row=>row.backup)).toEqual([false,true]);
});

it('Rust reports with ids: two candidates on one host are two places, and the primary is never described as the backup',async()=>{
  const {result,check}=startHook([rust('same1'),rust('same2'),rust('both'),rust('both')],{state:sameHostState});
  await until(62_000);
  // The backup failed first, then only the primary: neither is a second sighting.
  expect(check).toHaveBeenCalledTimes(2);
  expect(rustPhase(result)).toBe('pending');
  expect(result.current.popup.shown).toBeNull();
  // Both fail a minute after the primary first did: the primary is confirmed, the backup starts over.
  await until(123_000);
  expect(check).toHaveBeenCalledTimes(3);
  expect(groupAlerts(result.current.popup.shown!).rows.map(row=>[row.text,row.backup])).toEqual([['P 的大陆访问地址 1 example.com 打开后显示页面不存在',false]]);
  await until(184_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(groupAlerts(result.current.popup.shown!).rows.map(row=>[row.text,row.backup])).toEqual([
    ['P 的大陆访问地址 1 example.com 打开后显示页面不存在',false],['P 的备用大陆访问地址 2 example.com 打开后显示页面不存在',true]]);
});

it('Rust reports without ids (older backend): two candidates on one host share a place, and a failing primary still reads as primary',async()=>{
  const {result}=startHook([rust('same1',false),rust('same2',false),rust('both',false)],{state:sameHostState});
  await until(62_000);
  // Known limit without ids: the two addresses cannot be told apart, so this confirms.
  expect(rustPhase(result)).toBe('alert');
  expect(groupAlerts(result.current.popup.shown!).backupOnly).toBe(false);
  act(()=>result.current.monitor.runNow());
  await until(64_000);
  expect(groupAlerts(result.current.popup.shown!).rows.map(row=>row.backup)).toEqual([false]);
});

it.each([true,false])('Rust reports (ids %s): the primary answering 404 and 5xx by turns is confirmed on the second check',async ids=>{
  const steps=Array.from({length:200},(_,index)=>rust(index%2?'five':'a',ids));
  const {result,check}=startHook(steps,{state:rustState});
  await until(62_000);
  expect(check).toHaveBeenCalledTimes(2);
  expect(rustPhase(result)).toBe('alert');
  expect(result.current.popup.shown).toHaveLength(1);
  await until(2*HOUR);
  expect(check).toHaveBeenCalledTimes(2);
});

// ---- The official link "could not confirm" (`passed` + `official_unconfirmed`, from the Rust
// backend; the reviewer's third pass). With nothing found there before it is ignored; with a
// problem already seen there it neither clears nor resets that problem. ----

const officialState:State={...rustState,pools:[{...rustState.pools![0],candidates:[rustState.pools![0].candidates[0]]}]};
const official=(name:keyof typeof officialReports)=>structuredClone(officialReports[name]) as RedirectCheck;
const officialFault=(result:{current:{monitor:ReturnType<typeof useRedirectMonitor>}})=>result.current.monitor.getRecord(rustLink)?.faults?.find(fault=>fault.signature==='target:official');

it('H1: 404 at 0 s, nothing answered at 60 s, 404 again at 90 s: confirmed and shown at 90 s',async()=>{
  // 0 s official 404; 60 s a network blip (redirect unknown, official "could not confirm");
  // 90 s back online, official 404 again; 150 s official times out, the mirror opens.
  const {result,check}=startHook([official('pfp'),official('uiu'),official('pfp'),official('pip'),official('ppp')],{state:officialState});
  await until(1_000);
  expect(rustPhase(result)).toBe('pending');
  await until(62_000);
  expect(check).toHaveBeenCalledTimes(2);
  // The first 404 is kept, waiting for its retried recheck.
  expect(rustPhase(result)).toBe('pending');
  expect(officialFault(result)).toMatchObject({confirmed:false,firstFailedAt:expect.any(Number)});
  await until(90_000);
  act(()=>window.dispatchEvent(new Event('online')));
  await until(91_500);
  expect(check).toHaveBeenCalledTimes(3);
  expect(rustPhase(result)).toBe('alert');
  expect(groupAlerts(result.current.popup.shown!).rows.map(row=>row.text)).toEqual(['P 的官网链接 example.org 打开后显示页面不存在']);
  act(()=>result.current.popup.close());
  // 150 s: the official link only "could not confirm": still unresolved, not 未发现问题.
  await until(150_000);
  act(()=>result.current.monitor.runNow());
  await until(152_000);
  expect(check).toHaveBeenCalledTimes(4);
  expect(rustPhase(result)).toBe('attention');
  expect(result.current.monitor.summary.unresolved).toBe(1);
  expect(officialFault(result)).toMatchObject({confirmed:true,active:false});
  expect(result.current.monitor.resultStatus).toBe('attention');
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at-v2')).toBeNull();
  // Retried five minutes later: the official link really opens, and only now it has recovered.
  await until(152_000+UNKNOWN_RETRY_MS[0]+2_000);
  expect(check).toHaveBeenCalledTimes(5);
  expect(rustPhase(result)).toBe('healthy');
  expect(result.current.monitor.unresolved).toHaveLength(0);
});

it('H1: after a confirmed official failure, a whole round where only the official link times out keeps it and writes no completion',async()=>{
  const {result,check}=startHook([official('pfp'),official('pfp'),official('pip'),official('pip'),official('pip'),official('pip'),official('ppp')],{state:officialState});
  await until(62_000);
  expect(rustPhase(result)).toBe('alert');
  act(()=>result.current.popup.close());
  // The next round: everything passes except that the official link could not be confirmed.
  await until(12*HOUR+3*60_000);
  expect(check).toHaveBeenCalledTimes(3);
  expect(rustPhase(result)).toBe('attention');
  expect(result.current.monitor.summary).toEqual({alert:0,unresolved:1,attention:0});
  expect(result.current.monitor.resultStatus).toBe('attention');
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at-v2')).toBeNull();
  // Its three retries cannot confirm it either: still kept, nothing written, no new window.
  await until(12*HOUR+3*60_000+(5+15+60)*60_000+10_000);
  expect(check).toHaveBeenCalledTimes(6);
  expect(officialFault(result)).toMatchObject({confirmed:true});
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at-v2')).toBeNull();
  expect(result.current.popup.shown).toBeNull();
  // A manual round where it really opens: recovered, and the round is recorded as healthy.
  act(()=>result.current.monitor.runNow());
  await until(12*HOUR+3*60_000+(5+15+60)*60_000+15_000);
  expect(check).toHaveBeenCalledTimes(7);
  expect(rustPhase(result)).toBe('healthy');
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at-v2')).not.toBeNull();
});

it('H1: with nothing found at the official link, "could not confirm" is ignored',async()=>{
  const {result}=startHook([official('pip')],{state:officialState});
  await until(1_500);
  expect(rustPhase(result)).toBe('healthy');
  expect(result.current.monitor.summary).toEqual({alert:0,unresolved:0,attention:0});
  expect(localStorage.getItem('redirect-monitor-enabled-completed-at-v2')).not.toBeNull();
});

it('H2: the same sync status listed in another order does not check the links again',async()=>{
  const status=['a','b'].map(accountId=>({accountId,status:'synced',message:'已同步'}));
  const withOrder=(reversed:boolean):State=>({...data,pools:[{...pool,accountIds:['a','b'],syncStatus:reversed?[...status].reverse():status}]});
  const {result,rerender,check}=startHook(Array.from({length:10},()=>'dns'),{state:withOrder(false)});
  await until(62_000);
  expect(result.current.popup.shown).toHaveLength(1);
  act(()=>result.current.popup.close());
  rerender({blocked:false,state:withOrder(true)});
  await until(10*60_000);
  expect(check).toHaveBeenCalledTimes(2);
  expect(phase(result)).toBe('alert');
  expect(result.current.popup.shown).toBeNull();
  await vi.dynamicImportSettled();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
  // A real change of a status still checks them again.
  rerender({blocked:false,state:{...withOrder(true),pools:[{...pool,accountIds:['a','b'],syncStatus:[{...status[1],status:'unsynced'},status[0]]}]}});
  await until(10*60_000+2_000);
  expect(check).toHaveBeenCalledTimes(3);
});
