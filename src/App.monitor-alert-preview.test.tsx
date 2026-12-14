import {act,cleanup,fireEvent,render,screen,within} from '@testing-library/react';
import {afterEach,beforeEach,expect,it,vi} from 'vitest';

const windowApi=vi.hoisted(()=>({getCurrentWindow:vi.fn(()=>{throw new Error('not in the desktop app');})}));
vi.mock('@tauri-apps/api/window',()=>({UserAttentionType:{Critical:1},getCurrentWindow:windowApi.getCurrentWindow}));

beforeEach(()=>{
  vi.resetModules();
  vi.useFakeTimers();
  localStorage.clear();
  Object.defineProperty(HTMLElement.prototype,'scrollIntoView',{configurable:true,value:vi.fn()});
  vi.spyOn(HTMLElement.prototype,'getClientRects').mockImplementation(function(this:HTMLElement){return (this.hidden||getComputedStyle(this).display==='none'?[]:[new DOMRect(12,12,120,32)]) as unknown as DOMRectList;});
});
afterEach(()=>{
  cleanup();vi.useRealTimers();vi.restoreAllMocks();localStorage.clear();
  delete (HTMLElement.prototype as unknown as Record<string,unknown>).scrollIntoView;
  window.history.replaceState({},'','/?preview=1');
});
const advance=async(ms:number)=>{await act(async()=>{await vi.advanceTimersByTimeAsync(ms);});};

it('shows the alert example in the local preview a few seconds after the first failure, without the dock request',async()=>{
  window.history.replaceState({},'','/?preview=1&alertPreview=1&visualReview=1');
  const {default:App}=await import('./App');
  const {PREVIEW_CONFIRM_DELAY_MS}=await import('./useRedirectMonitor');
  await act(async()=>{render(<App/>);});
  await advance(0);
  fireEvent.click(screen.getByRole('checkbox',{name:/未开启/}));
  await advance(1_000);
  expect(screen.queryByRole('dialog',{name:'有短链接现在打不开'})).toBeNull();
  await advance(PREVIEW_CONFIRM_DELAY_MS);
  const dialog=screen.getByRole('dialog',{name:'有短链接现在打不开'});
  expect(within(dialog).getAllByRole('listitem').map(item=>item.textContent)).toEqual(['示例平台 的大陆访问地址 cn.example.com 域名已经解析不出来 · 影响 1 条短链接']);
  expect(windowApi.getCurrentWindow).not.toHaveBeenCalled();
});

it('keeps the regular one-minute confirmation in the preview without the alert example',async()=>{
  window.history.replaceState({},'','/?preview=1&monitorPreview=1');
  const {default:App}=await import('./App');
  await act(async()=>{render(<App/>);});
  await advance(0);
  fireEvent.click(screen.getByRole('checkbox',{name:/未开启/}));
  await advance(1_000);
  await advance(10_000);
  expect(screen.queryByRole('dialog',{name:'有短链接现在打不开'})).toBeNull();
  await advance(60_000);
  // The varied example fails at the short link's own redirect.
  const dialog=screen.getByRole('dialog',{name:'有短链接现在打不开'});
  expect(within(dialog).getByRole('listitem').textContent).toContain('/guide：示例首跳位置不符。');
  expect(within(dialog).getByRole('button',{name:'查看需关注'})).toBeTruthy();
  // The preview's passing reports carry the new fields and still count as valid.
  fireEvent.click(within(dialog).getByRole('button',{name:'知道了'}));
  expect(within(screen.getByRole('row',{name:'https://go.example.com/r/welcome'})).getByText('跳转和目标地址正常')).toBeTruthy();
  expect(windowApi.getCurrentWindow).not.toHaveBeenCalled();
});
