import {act,cleanup,fireEvent,render,renderHook,screen} from '@testing-library/react';
import {useState} from 'react';
import {afterEach,expect,it,vi} from 'vitest';
import MonitorAlertDialog,{MAX_ALERT_ROWS,groupAlerts,requestAttention,useMonitorAlertPopup} from './MonitorAlert';
import type {MonitorAlert,MonitorFault,MonitorIssue,MonitorRecord} from './useRedirectMonitor';
import Dialog from './Dialog';

const windowApi=vi.hoisted(()=>({requestUserAttention:vi.fn(async(_kind:unknown)=>{}),getCurrentWindow:vi.fn()}));
vi.mock('@tauri-apps/api/window',()=>({
  UserAttentionType:{Critical:1,Informational:2},
  getCurrentWindow:windowApi.getCurrentWindow,
}));
afterEach(()=>{cleanup();vi.clearAllMocks();});

const record=(patch:Partial<MonitorRecord>):MonitorRecord=>({identity:'i',phase:'alert',checkedAt:'2026-12-01T00:00:00Z',message:'示例',dnsMode:'system',unresolvedAlert:true,...patch});
const fault=(part:MonitorFault['part'],message:string,issue?:MonitorIssue):MonitorFault=>({signature:issue?`target:${issue.role}:${issue.host}:${issue.reason}`:`${part}:x`,part,issue,message,confirmed:true,active:true,firstFailedAt:0,lastFailedAt:0});
// The confirmed problems follow the record: one per failed target, else the redirect.
const alert=(slug:string,patch:Partial<MonitorRecord>):MonitorAlert=>{
  const value=record(patch);
  return {
    key:JSON.stringify(['d',slug]),
    link:{domainId:'d',slug,cnUrl:'',defaultUrl:'',updated:'u'},
    domain:{id:'d',accountId:'a',zoneId:'z',host:'go.example.com',prefix:'r',routeId:'route'},
    record:value,
    faults:value.part==='target'&&value.issues?.length?value.issues.map(issue=>fault('target',value.message,issue)):[fault('redirect',value.message)],
  };
};
const unresolvable=(slug:string,pool='pool1',host='mirror.example')=>alert(slug,{part:'target',poolId:pool,poolName:pool==='pool1'?'示例平台':'另一个平台',reason:'dns_unresolvable',
  issues:[{role:'mainland',label:'大陆访问地址',host,reason:'dns_unresolvable'}]});

it('merges links that fail at the same platform address into one counted row; mixed problems read 打不开',()=>{
  const {rows,hidden}=groupAlerts([
    unresolvable('a'),unresolvable('b'),unresolvable('c'),
    unresolvable('d','pool2'),
    unresolvable('e','pool1','backup.example'),
    alert('f',{part:'target',poolId:'pool1',poolName:'示例平台',reason:'http_missing',issues:[{role:'mainland',label:'大陆访问地址',host:'mirror.example',reason:'http_missing'}]}),
    alert('g',{part:'redirect',reason:'location_mismatch',message:'首跳地址与本地配置不一致'}),
  ]);
  expect(hidden).toBe(0);
  // f fails at the same address as a–c with another problem: one place, so one row.
  expect(rows.map(row=>[row.text,row.links])).toEqual([
    ['示例平台 的大陆访问地址 mirror.example 打不开',4],
    ['另一个平台 的大陆访问地址 mirror.example 域名已经解析不出来',1],
    ['示例平台 的大陆访问地址 backup.example 域名已经解析不出来',1],
    ['go.example.com/r/g：首跳地址与本地配置不一致',1],
  ]);
  // Without f, the row names the one problem the three links share.
  expect(groupAlerts([unresolvable('a'),unresolvable('b'),unresolvable('c')]).rows.map(row=>[row.text,row.links])).toEqual([['示例平台 的大陆访问地址 mirror.example 域名已经解析不出来',3]]);
  expect(rows.at(-1)?.part).toBe('redirect');
});

it('lists manual links by host without a platform name and caps the rows',()=>{
  const manual=alert('m',{part:'target',poolId:null,poolName:null,issues:[{role:'official',label:'其他地区打开的网址',host:'example.org',reason:'http_server_error'}]});
  expect(groupAlerts([manual]).rows[0].text).toBe('其他地区打开的网址 example.org 网站服务器报错');
  const many=Array.from({length:MAX_ALERT_ROWS+3},(_,index)=>alert(`r${index}`,{part:'redirect',message:'跳转异常'}));
  const {rows,hidden}=groupAlerts(many);
  expect(rows).toHaveLength(MAX_ALERT_ROWS);
  expect(hidden).toBe(3);
});

it('skips the dock request in the local preview',async()=>{
  // The test page runs with ?preview=1.
  requestAttention();
  await vi.dynamicImportSettled();
  expect(windowApi.getCurrentWindow).not.toHaveBeenCalled();
});

it('opens once per cause: more links with a cause already shown only raise its count; a new cause or a recurrence opens it again',async()=>{
  const a=unresolvable('a'),b=unresolvable('b'),c=unresolvable('c','pool1','backup.example');
  const {result,rerender}=renderHook(props=>useMonitorAlertPopup(props),{initialProps:{alerts:[] as MonitorAlert[],unresolved:[] as MonitorAlert[],blocked:false}});
  expect(result.current.shown).toBeNull();
  // Waits while another window is open.
  rerender({alerts:[a],unresolved:[a],blocked:true});
  expect(result.current.shown).toBeNull();
  rerender({alerts:[a],unresolved:[a],blocked:false});
  expect(result.current.shown?.map(item=>item.key)).toEqual([a.key]);
  act(()=>result.current.close());
  // The same cause again (a new array, same key): no second window.
  rerender({alerts:[{...a}],unresolved:[a],blocked:false});
  expect(result.current.shown).toBeNull();
  // Another link with the same cause: still no second window.
  rerender({alerts:[a,b],unresolved:[a,b],blocked:false});
  expect(result.current.shown).toBeNull();
  // A different cause opens it again with everything failing now.
  rerender({alerts:[a,b,c],unresolved:[a,b,c],blocked:false});
  expect(result.current.shown?.map(item=>item.key)).toEqual([a.key,b.key,c.key]);
  act(()=>result.current.close());
  // A link that could not be checked keeps its cause remembered: failing again is not new.
  rerender({alerts:[b,c],unresolved:[a,b,c],blocked:false});
  rerender({alerts:[a,b,c],unresolved:[a,b,c],blocked:false});
  expect(result.current.shown).toBeNull();
  // Everything recovered: the memory is cleared and a later failure is new.
  rerender({alerts:[],unresolved:[],blocked:false});
  rerender({alerts:[a],unresolved:[a],blocked:false});
  expect(result.current.shown?.map(item=>item.key)).toEqual([a.key]);
});

it('keeps a cause that was never on screen waiting, even if it could not be checked meanwhile',()=>{
  const a=unresolvable('a');
  const {result,rerender}=renderHook(props=>useMonitorAlertPopup(props),{initialProps:{alerts:[a],unresolved:[a],blocked:true}});
  expect(result.current.shown).toBeNull();
  // The next check could not finish: no current alert, still unresolved.
  rerender({alerts:[],unresolved:[a],blocked:true});
  rerender({alerts:[],unresolved:[a],blocked:false});
  expect(result.current.shown).toBeNull();
  // Failing again after the other window closed: shown now.
  rerender({alerts:[a],unresolved:[a],blocked:false});
  expect(result.current.shown?.map(item=>item.key)).toEqual([a.key]);
});

it('updates an open window in place and closes it once nothing is failing',()=>{
  const a=unresolvable('a'),b=unresolvable('b');
  const {result,rerender}=renderHook(props=>useMonitorAlertPopup(props),{initialProps:{alerts:[a],unresolved:[a],blocked:false}});
  expect(result.current.shown).toHaveLength(1);
  // Its own window counts as open now; new failures still show in it.
  rerender({alerts:[a,b],unresolved:[a,b],blocked:true});
  expect(result.current.shown).toHaveLength(2);
  rerender({alerts:[b],unresolved:[b],blocked:true});
  expect(result.current.shown?.map(item=>item.key)).toEqual([b.key]);
  // Recovered while the window is open: it closes by itself.
  rerender({alerts:[],unresolved:[],blocked:true});
  expect(result.current.shown).toBeNull();
  rerender({alerts:[],unresolved:[],blocked:false});
  expect(result.current.shown).toBeNull();
});

it('names a backup mainland address as one visitors do not use now, and says so when every problem is one',()=>{
  const backup=(slug:string)=>alert(slug,{part:'target',poolId:'pool1',poolName:'示例平台',issues:[{role:'mainland',label:'大陆访问地址',host:'mirror.example',reason:'dns_unresolvable',primary:false}]});
  const primary=(slug:string)=>alert(slug,{part:'target',poolId:'pool1',poolName:'示例平台',issues:[{role:'mainland',label:'大陆访问地址',host:'mirror.example',reason:'dns_unresolvable',primary:true}]});
  const {rows,backupOnly}=groupAlerts([backup('a'),backup('b'),backup('c'),primary('d')]);
  // Same host and problem, but backup and primary are different causes.
  expect(rows.map(row=>[row.text,row.links,row.backup])).toEqual([
    ['示例平台 的备用大陆访问地址 mirror.example 域名已经解析不出来',3,true],
    ['示例平台 的大陆访问地址 mirror.example 域名已经解析不出来',1,false],
  ]);
  expect(backupOnly).toBe(false);
  const view=render(<MonitorAlertDialog alerts={[backup('a'),backup('b'),backup('c')]} onClose={vi.fn()} onOpenPools={vi.fn()} onShowAttention={vi.fn()}/>);
  const dialog=screen.getByRole('dialog',{name:'有短链接现在打不开'});
  expect(dialog.textContent).toContain('示例平台 的备用大陆访问地址 mirror.example 域名已经解析不出来 · 涉及 3 条短链接，平常访客不走这个地址');
  expect(dialog.textContent).toContain('平常访客走的不是这些地址');
  expect(dialog.textContent).not.toContain('访客现在点这些短链接会打不开');
  view.unmount();
  render(<MonitorAlertDialog alerts={[backup('a'),primary('d')]} onClose={vi.fn()} onOpenPools={vi.fn()} onShowAttention={vi.fn()}/>);
  const mixed=screen.getByRole('dialog',{name:'有短链接现在打不开'});
  expect(mixed.textContent).toContain('访客现在点这些短链接会打不开或去错地方');
  expect(mixed.textContent).toContain('示例平台 的大陆访问地址 mirror.example 域名已经解析不出来 · 影响 1 条短链接');
});

it('counts the unlisted problems without promising the list shows every one of them',()=>{
  const many=Array.from({length:MAX_ALERT_ROWS+2},(_,index)=>alert(`r${index}`,{part:'redirect',message:'跳转异常'}));
  render(<MonitorAlertDialog alerts={many} onClose={vi.fn()} onOpenPools={vi.fn()} onShowAttention={vi.fn()}/>);
  expect(screen.getByText('另有 2 个问题没有列出。在短链接列表里点「只看需关注」，可以找到所有出问题的短链接。')).toBeTruthy();
});

it('counts dialogs that are open anywhere, including ones a child component opens and closes on its own',async()=>{
  const {useOpenDialogCount}=await import('./Dialog');
  const seen:number[]=[];
  function Probe(){seen.push(useOpenDialogCount());return null;}
  // Like the 平台地址 editor: the dialog's own component state opens and closes it,
  // so nothing re-renders the component that waits.
  function Owner(){const [open,setOpen]=useState(true);return open?<Dialog title="编辑" onClose={()=>setOpen(false)}><p>内容</p></Dialog>:null;}
  render(<><Probe/><Owner/></>);
  expect(screen.getByRole('dialog',{name:'编辑'})).toBeTruthy();
  expect(seen.at(-1)).toBe(1);
  fireEvent.click(screen.getByRole('button',{name:'关闭'}));
  expect(screen.queryByRole('dialog',{name:'编辑'})).toBeNull();
  expect(seen.at(-1)).toBe(0);
});
