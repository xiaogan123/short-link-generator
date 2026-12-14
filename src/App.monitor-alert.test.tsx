import {act,cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {afterEach,beforeEach,expect,it,vi} from 'vitest';
import App from './App';
import type {RedirectCheck} from './types';

const m=vi.hoisted(()=>({mode:'fail' as 'fail'|'pass'|'redirect',redirect:0}));
const windowApi=vi.hoisted(()=>({requestUserAttention:vi.fn(async(_kind:unknown)=>{})}));
vi.mock('@tauri-apps/api/window',()=>({
  UserAttentionType:{Critical:1,Informational:2},
  getCurrentWindow:()=>({requestUserAttention:windowApi.requestUserAttention}),
}));
vi.mock('./bridge',()=>({
  preview:false,
  errorMessage:(error:unknown)=>error instanceof Error?error.message:String(error),
  dispatch:async(action:string,payload?:{slug?:string})=>{
    if(action==='get_state')return {accounts:[{id:'a',label:'示例账户',zoneCount:1,checkedAt:null,hasResources:true,needsSelftestKey:false}],
      domains:[{id:'d',accountId:'a',zoneId:'z',host:'go.example.com',prefix:'r',routeId:'route'}],
      links:[...['one','two','three'].map(slug=>({domainId:'d',slug,poolId:'pool1',code:'Code1',cnUrl:'https://mirror.example/join?code=Code1',defaultUrl:'https://www.example.org/join?code=Code1',updated:'2026-12-01T00:00:00Z'})),
        {domainId:'d',slug:'manual',cnUrl:'https://example.com/zh',defaultUrl:'https://example.org/en',updated:'2026-12-01T00:00:00Z'}],
      pools:[{id:'pool1',name:'示例平台',official:{prefix:'https://www.example.org/join?code=',suffix:''},candidates:[{id:'c1',prefix:'https://mirror.example/join?code=',suffix:'',enabled:true}],updated:'2026-12-01T00:00:00Z',accountIds:['a']}],
      pendingOperations:[],pendingActions:[]};
    if(action==='check_update')return {status:'unavailable'};
    if(action==='check_link_redirect'){
      m.redirect++;
      const checkedAt=new Date().toISOString();
      const official={role:'official',label:'官网链接',host:'www.example.org',status:'passed',reason:'http_success',message:'官网链接 www.example.org 能正常打开。',dnsMode:'system'} as const;
      if(payload?.slug==='manual'||m.mode==='pass')return {status:'passed',message:'短链接跳转与本地配置一致，目标地址没有发现打不开的情况',reason:'location_match',checkedAt,dnsMode:'system',part:null,
        targets:[official],poolId:null,poolName:null} satisfies RedirectCheck;
      if(m.mode==='redirect')return {status:'failed',message:'首跳地址与本地配置不一致',reason:'location_mismatch',checkedAt,dnsMode:'system',part:'redirect',targets:[],poolId:null,poolName:null} satisfies RedirectCheck;
      const message='大陆访问地址 mirror.example 的域名已经解析不出来了，大陆访客点这条短链会打不开。请到「平台地址」页给「示例平台」换一个能用的大陆访问地址。';
      return {status:'failed',message,reason:'dns_unresolvable',checkedAt,dnsMode:'system',part:'target',poolId:'pool1',poolName:'示例平台',
        targets:[official,{role:'mainland',label:'大陆访问地址',host:'mirror.example',status:'failed',reason:'dns_unresolvable',message,dnsMode:'mainland'}]} satisfies RedirectCheck;
    }
    if(action==='check_pool_health')return {poolId:'pool1',accounts:[]};
    if(action==='selftest_link')return {status:'passed',message:'跳转正常。',checks:[]};
    if(action==='check_link_targets'){
      const checkedAt=new Date().toISOString();
      return {checkedAt,dnsMode:'system',checks:[
        {label:'大陆访问地址',status:'failed',reason:'dns_unresolvable',stage:'dns',message:'这个域名已经解析不出来了（域名不存在或解析已撤掉），访客打不开',checkedAt,source:'local',url:'https://mirror.example/join',dnsMode:'mainland'},
        {label:'默认链接（中国大陆以外访客）',status:'passed',reason:'http_success',stage:'response',message:'当前电脑已收到网站的正常响应',checkedAt,source:'local',url:'https://example.org/en',dnsMode:'system'}]};
    }
    throw new Error(`Unexpected action: ${action}`);
  },
}));

beforeEach(()=>{
  vi.useFakeTimers();
  vi.setSystemTime(new Date('2026-12-14T00:00:00Z'));
  localStorage.clear();
  m.mode='fail';m.redirect=0;
  Object.defineProperty(HTMLElement.prototype,'scrollIntoView',{configurable:true,value:vi.fn()});
  vi.spyOn(HTMLElement.prototype,'getClientRects').mockImplementation(function(this:HTMLElement){return (this.hidden||getComputedStyle(this).display==='none'?[]:[new DOMRect(12,12,120,32)]) as unknown as DOMRectList;});
});
afterEach(()=>{delete (HTMLElement.prototype as unknown as Record<string,unknown>).scrollIntoView;cleanup();vi.useRealTimers();vi.restoreAllMocks();windowApi.requestUserAttention.mockClear();localStorage.clear();});
const advance=async(ms:number)=>{await act(async()=>{await vi.advanceTimersByTimeAsync(ms);});};
const alertDialog=()=>screen.queryByRole('dialog',{name:'有短链接现在打不开'});

async function startMonitor() {
  await act(async()=>{render(<App/>);});
  await advance(0);
  fireEvent.click(screen.getByRole('checkbox',{name:/未开启/}));
  // One round over four links, 250 ms apart.
  await advance(2_000);
}

it('opens one grouped window after the failure is confirmed, then goes to the platform page',async()=>{
  await startMonitor();
  expect(m.redirect).toBe(4);
  // The first failure is only 待复查: no window yet.
  expect(alertDialog()).toBeNull();
  expect(within(screen.getByRole('row',{name:'https://go.example.com/r/one'})).getByText('待复查')).toBeTruthy();
  await advance(60_000);
  const dialog=alertDialog()!;
  expect(dialog).toBeTruthy();
  const rows=within(dialog).getAllByRole('listitem').map(item=>item.textContent);
  expect(rows).toEqual(['示例平台 的大陆访问地址 mirror.example 域名已经解析不出来 · 影响 3 条短链接']);
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
  expect(windowApi.requestUserAttention).toHaveBeenCalledWith(1);
  // The list and banner name the problem as a target address.
  expect(within(screen.getByRole('row',{name:'https://go.example.com/r/one'})).getByText('目标地址打不开')).toBeTruthy();
  expect(screen.getByText('自动巡检：3 条短链接的目标地址打不开')).toBeTruthy();
  fireEvent.click(within(dialog).getByRole('button',{name:'去平台地址'}));
  expect(alertDialog()).toBeNull();
  expect(screen.getByRole('button',{name:'平台地址'}).getAttribute('aria-current')).toBe('page');
});

it('does not open again for the same batch, and opens again when it fails after recovering',async()=>{
  await startMonitor();
  await advance(60_000);
  fireEvent.click(within(alertDialog()!).getByRole('button',{name:'知道了'}));
  expect(alertDialog()).toBeNull();
  // Another round still fails: the same batch, no window.
  fireEvent.click(screen.getByRole('button',{name:/立即巡检/}));
  await advance(2_000);
  await advance(60_000);
  expect(alertDialog()).toBeNull();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
  // Recovered, then broken again: a new window after the confirmation.
  m.mode='pass';
  fireEvent.click(screen.getByRole('button',{name:/立即巡检/}));
  await advance(2_000);
  expect(screen.queryByText(/目标地址打不开/)).toBeNull();
  m.mode='fail';
  fireEvent.click(screen.getByRole('button',{name:/立即巡检/}));
  await advance(2_000);
  expect(alertDialog()).toBeNull();
  await advance(60_000);
  expect(alertDialog()).toBeTruthy();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(2);
});

it('waits for an open editing window to close before showing itself',async()=>{
  await startMonitor();
  fireEvent.click(screen.getAllByRole('button',{name:'新建链接'})[0]);
  const editor=screen.getByRole('dialog',{name:'创建短链接'});
  await advance(60_000);
  // Confirmed, but the editor stays the only window.
  expect(screen.getByText('自动巡检：3 条短链接的目标地址打不开')).toBeTruthy();
  expect(alertDialog()).toBeNull();
  expect(windowApi.requestUserAttention).not.toHaveBeenCalled();
  fireEvent.click(within(editor).getByRole('button',{name:'取消'}));
  await advance(0);
  expect(screen.queryByRole('dialog',{name:'创建短链接'})).toBeNull();
  expect(alertDialog()).toBeTruthy();
  expect(windowApi.requestUserAttention).toHaveBeenCalledTimes(1);
});

it('sends a failed short-link redirect to the attention list instead of the platform page',async()=>{
  // Every pool link fails at its own redirect; the manual one passes.
  m.mode='redirect';
  await startMonitor();
  await advance(60_000);
  const dialog=alertDialog()!;
  expect(within(dialog).getAllByRole('listitem')).toHaveLength(3);
  expect(within(dialog).getAllByRole('listitem')[0].textContent).toBe('go.example.com/r/one：首跳地址与本地配置不一致');
  expect(within(screen.getByRole('row',{name:'https://go.example.com/r/one'})).getByText('短链接跳转异常')).toBeTruthy();
  fireEvent.click(within(dialog).getByRole('button',{name:'查看需关注'}));
  expect(alertDialog()).toBeNull();
  expect(screen.getByRole('button',{name:'只看需关注'}).getAttribute('aria-pressed')).toBe('true');
});

it('shows a mainland lookup and a missing domain in the manual check without breaking the dialog',async()=>{
  await act(async()=>{render(<App/>);});
  await advance(0);
  fireEvent.click(screen.getByRole('button',{name:'检测 manual'}));
  await advance(0);
  const dialog=screen.getByRole('dialog',{name:'链接检测'});
  const rows=within(dialog).getAllByText(/来源：/).map(item=>item.textContent);
  expect(rows[0]).toContain('来源：本机网络 · 大陆公共 DNS');
  expect(rows[1]).toContain('来源：本机网络 ·');
  expect(rows[1]).not.toContain('大陆公共 DNS');
  expect(within(dialog).getByText('本机失败')).toBeTruthy();
  expect(dialog.textContent).toContain('这个域名已经解析不出来了');
  // A definite failure is not offered the "VPN may be the cause" retry.
  expect(within(dialog).queryByRole('button',{name:'兼容 VPN 再测一次'})).toBeNull();
  fireEvent.click(within(dialog).getByRole('button',{name:'完成'}));
  expect(within(screen.getByRole('row',{name:'https://go.example.com/r/manual'})).getByText('本机检测发现失败')).toBeTruthy();
});
