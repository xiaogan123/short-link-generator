import {act,cleanup,fireEvent,render,renderHook,screen} from '@testing-library/react';
import {useState} from 'react';
import {afterEach,expect,it,vi} from 'vitest';
import {MAX_ALERT_ROWS,groupAlerts,requestAttention,useMonitorAlertPopup} from './MonitorAlert';
import type {MonitorAlert,MonitorRecord} from './useRedirectMonitor';
import Dialog from './Dialog';

const windowApi=vi.hoisted(()=>({requestUserAttention:vi.fn(async(_kind:unknown)=>{}),getCurrentWindow:vi.fn()}));
vi.mock('@tauri-apps/api/window',()=>({
  UserAttentionType:{Critical:1,Informational:2},
  getCurrentWindow:windowApi.getCurrentWindow,
}));
afterEach(()=>{cleanup();vi.clearAllMocks();});

const record=(patch:Partial<MonitorRecord>):MonitorRecord=>({identity:'i',phase:'alert',checkedAt:'2026-12-01T00:00:00Z',message:'示例',dnsMode:'system',failures:2,unresolvedAlert:true,...patch});
const alert=(slug:string,patch:Partial<MonitorRecord>):MonitorAlert=>({
  key:JSON.stringify(['d',slug]),
  link:{domainId:'d',slug,cnUrl:'',defaultUrl:'',updated:'u'},
  domain:{id:'d',accountId:'a',zoneId:'z',host:'go.example.com',prefix:'r',routeId:'route'},
  record:record(patch),
});
const unresolvable=(slug:string,pool='pool1',host='mirror.example')=>alert(slug,{part:'target',poolId:pool,poolName:pool==='pool1'?'示例平台':'另一个平台',reason:'dns_unresolvable',
  issues:[{role:'mainland',label:'大陆访问地址',host,reason:'dns_unresolvable'}]});

it('merges links that fail for the same platform, host and problem into one counted row',()=>{
  const {rows,hidden}=groupAlerts([
    unresolvable('a'),unresolvable('b'),unresolvable('c'),
    unresolvable('d','pool2'),
    unresolvable('e','pool1','backup.example'),
    alert('f',{part:'target',poolId:'pool1',poolName:'示例平台',reason:'http_missing',issues:[{role:'mainland',label:'大陆访问地址',host:'mirror.example',reason:'http_missing'}]}),
    alert('g',{part:'redirect',reason:'location_mismatch',message:'首跳地址与本地配置不一致'}),
  ]);
  expect(hidden).toBe(0);
  expect(rows.map(row=>[row.text,row.links])).toEqual([
    ['示例平台 的大陆访问地址 mirror.example 域名已经解析不出来',3],
    ['另一个平台 的大陆访问地址 mirror.example 域名已经解析不出来',1],
    ['示例平台 的大陆访问地址 backup.example 域名已经解析不出来',1],
    ['示例平台 的大陆访问地址 mirror.example 打开后显示页面不存在',1],
    ['go.example.com/r/g：首跳地址与本地配置不一致',1],
  ]);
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

it('opens once per batch, adds new failures, forgets after recovery and waits for other windows',async()=>{
  const a=unresolvable('a'),b=unresolvable('b');
  const keys=(...items:MonitorAlert[])=>new Set(items.map(item=>item.key));
  const {result,rerender}=renderHook(props=>useMonitorAlertPopup(props),{initialProps:{alerts:[] as MonitorAlert[],alertKeys:new Set<string>(),blocked:false}});
  expect(result.current.shown).toBeNull();
  // Waits while another window is open.
  rerender({alerts:[a],alertKeys:keys(a),blocked:true});
  expect(result.current.shown).toBeNull();
  rerender({alerts:[a],alertKeys:keys(a),blocked:false});
  expect(result.current.shown?.map(item=>item.key)).toEqual([a.key]);
  act(()=>result.current.close());
  // The same batch again (a new array, same key): no second window.
  rerender({alerts:[{...a}],alertKeys:keys(a),blocked:false});
  expect(result.current.shown).toBeNull();
  // A new failure opens it again with everything still failing.
  rerender({alerts:[a,b],alertKeys:keys(a,b),blocked:false});
  expect(result.current.shown?.map(item=>item.key)).toEqual([a.key,b.key]);
  act(()=>result.current.close());
  // Everything recovered: the memory is cleared and a later failure is new.
  rerender({alerts:[],alertKeys:new Set(),blocked:false});
  rerender({alerts:[a],alertKeys:keys(a),blocked:false});
  expect(result.current.shown?.map(item=>item.key)).toEqual([a.key]);
});

it('updates an open window in place instead of queueing a second one',()=>{
  const a=unresolvable('a'),b=unresolvable('b');
  const {result,rerender}=renderHook(props=>useMonitorAlertPopup(props),{initialProps:{alerts:[a],alertKeys:new Set([a.key]),blocked:false}});
  expect(result.current.shown).toHaveLength(1);
  // Its own window counts as open now; new failures still show in it.
  rerender({alerts:[a,b],alertKeys:new Set([a.key,b.key]),blocked:true});
  expect(result.current.shown).toHaveLength(2);
  act(()=>result.current.close());
  rerender({alerts:[a,b],alertKeys:new Set([a.key,b.key]),blocked:false});
  expect(result.current.shown).toBeNull();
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
