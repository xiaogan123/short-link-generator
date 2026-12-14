// After a 平台地址 is saved without changes (which writes its cloud copy again) or its unfinished
// sync is completed, the links following it are checked again at once, so an old "missing in the
// cloud" alert does not stay until the next round.
import {act,cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {afterEach,beforeEach,expect,it,vi} from 'vitest';
import App from './App';
import type {RedirectCheck} from './types';

const m=vi.hoisted(()=>({fixed:false,pending:false,calls:[] as string[],applied:[] as string[]}));
vi.mock('@tauri-apps/api/window',()=>({UserAttentionType:{Critical:1},getCurrentWindow:()=>({requestUserAttention:async()=>{}})}));
vi.mock('./bridge',()=>{
  const pool={id:'p',name:'示例平台',official:{prefix:'https://www.example.org/join?code=',suffix:''},candidates:[{id:'c1',prefix:'https://mirror.example/join?code=',suffix:'',enabled:true}],
    updated:'2026-12-01T00:00:00Z',accountIds:['a'],syncStatus:[{accountId:'a',status:'synced',message:'已同步'}]};
  // Saving without changes returns exactly the same state: nothing in the fingerprint changes.
  const state=()=>({accounts:[{id:'a',label:'示例账户',zoneCount:1,checkedAt:null,hasResources:true,needsSelftestKey:false}],
    domains:[{id:'d',accountId:'a',zoneId:'z',host:'go.example.com',prefix:'r',routeId:'route'}],
    links:[{domainId:'d',slug:'one',poolId:'p',code:'Code1',cnUrl:'https://mirror.example/join?code=Code1',defaultUrl:'https://www.example.org/join?code=Code1',updated:'2026-12-01T00:00:00Z'}],
    pools:[pool],pendingOperations:m.pending?['同步']:[],pendingActions:m.pending?[{kind:'resume_pool_sync',poolId:'p',accountId:null,label:'继续同步示例平台'}]:[]});
  return {preview:false,errorMessage:(error:unknown)=>String(error),dispatch:async(action:string,payload:Record<string,unknown>={})=>{
    if(action==='get_state')return state();
    if(action==='check_update')return {status:'unavailable'};
    if(action==='check_pool_health')return {poolId:'p',accounts:[]};
    if(action==='prepare_change')return {id:'plan',title:payload.kind==='save_pool'?'保存平台地址':'继续同步地址池',steps:['写入云端'],warnings:[],expiresAt:new Date(Date.now()+300000).toISOString()};
    if(action==='apply_plan'){m.applied.push('apply');m.fixed=true;m.pending=false;return state();}
    if(action==='check_link_redirect'){
      m.calls.push(String(payload.slug));
      const checkedAt=new Date().toISOString();
      return (m.fixed
        ?{status:'passed',message:'没有发现问题',reason:'location_match',checkedAt,dnsMode:'system',part:null,targets:[],poolId:'p',poolName:'示例平台',redirectStatus:'passed'}
        :{status:'failed',message:'平台地址在云端缺失',reason:'worker_pool_missing',checkedAt,dnsMode:'system',part:'redirect',targets:[],poolId:'p',poolName:'示例平台',redirectStatus:'failed',redirectReason:'worker_pool_missing'}) satisfies RedirectCheck;
    }
    throw new Error(`Unexpected action: ${action}`);
  }};
});

beforeEach(()=>{
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-14T00:00:00Z'));
  localStorage.clear();
  m.fixed=false;m.pending=false;m.calls=[];m.applied=[];
  Object.defineProperty(HTMLElement.prototype,'scrollIntoView',{configurable:true,value:vi.fn()});
  vi.spyOn(HTMLElement.prototype,'getClientRects').mockImplementation(function(this:HTMLElement){return (this.hidden||getComputedStyle(this).display==='none'?[]:[new DOMRect(12,12,120,32)]) as unknown as DOMRectList;});
});
afterEach(()=>{delete (HTMLElement.prototype as unknown as Record<string,unknown>).scrollIntoView;cleanup();vi.useRealTimers();vi.restoreAllMocks();localStorage.clear();});
const advance=async(ms:number)=>{await act(async()=>{await vi.advanceTimersByTimeAsync(ms);});};

async function confirmedMissing() {
  await act(async()=>{render(<App/>);});
  await advance(0);
  fireEvent.click(screen.getByRole('checkbox',{name:/未开启/}));
  await advance(62_000);
  const alert=screen.getByRole('dialog',{name:'有短链接现在打不开'});
  fireEvent.click(within(alert).getByRole('button',{name:'知道了'}));
  expect(screen.getByText(/自动巡检：1 条短链接跳转异常/)).toBeTruthy();
  expect(m.calls).toEqual(['one','one']);
}

it('saving a 平台地址 without changes checks its links again and clears the old alert',async()=>{
  await confirmedMissing();
  fireEvent.click(screen.getByRole('button',{name:/^平台地址$/}));
  fireEvent.click(screen.getByRole('button',{name:'编辑地址'}));
  fireEvent.click(within(screen.getByRole('dialog',{name:/平台地址/})).getByRole('button',{name:'下一步，核对内容'}));
  await advance(0);
  fireEvent.click(within(screen.getByRole('dialog',{name:'保存平台地址'})).getByRole('button',{name:'确认并执行'}));
  await advance(1_000);
  expect(m.applied).toEqual(['apply']);
  expect(m.calls).toEqual(['one','one','one']);
  expect(screen.queryByText(/短链接跳转异常/)).toBeNull();
});

it('completing an unfinished sync checks its links again and clears the old alert',async()=>{
  m.pending=true;
  await confirmedMissing();
  fireEvent.click(screen.getByRole('button',{name:'继续同步'}));
  await advance(0);
  fireEvent.click(within(screen.getByRole('dialog',{name:'继续同步地址池'})).getByRole('button',{name:'确认并执行'}));
  await advance(1_000);
  expect(m.calls).toEqual(['one','one','one']);
  expect(screen.queryByText(/短链接跳转异常/)).toBeNull();
});
