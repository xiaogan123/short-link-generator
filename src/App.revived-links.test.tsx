// Adding a domain again while the cloud still holds its earlier short links makes them work again
// at once. The app says so right away, in a window that stays until it is dismissed, instead of
// the plain "域名已接入" notice in the status bar.
import { act, cleanup, fireEvent, render, screen, within } from '@testing-library/react';
import { afterEach, beforeEach, expect, it, vi } from 'vitest';
import App from './App';

const control = vi.hoisted(() => ({ revived: 0, host: '', installed: false }));
const account = { id: 'a', label: '示例账户', zones: [{ id: 'za', name: 'example.com', status: 'active' }], zoneCount: 1, checkedAt: null, hasResources: true, needsSelftestKey: false };
const state = () => ({
  accounts: [account],
  domains: control.installed ? [{ id: 'd1', accountId: 'a', zoneId: 'za', host: control.host, prefix: 'visit', routeId: 'r1' }] : [],
  links: [], pools: [], pendingActions: [],
  // The backend's record, word for word.
  pendingOperations: control.installed && control.revived
    ? [`添加域名 ${control.host} (j-1)：云端还留着这个主机名以前的 ${control.revived} 条短链接，现在重新生效了，本机列表里还看不到。请到该账户的「管理账户」点「从 Cloudflare 找回配置」把它们找回来`]
    : [],
});
vi.mock('./bridge', () => ({
  preview: false,
  errorMessage: (e: unknown) => (e instanceof Error ? e.message : String(e)),
  dispatch: async (action: string, payload: Record<string, unknown> = {}) => {
    if (action === 'get_state' || action === 'refresh_domains') return state();
    if (action === 'check_update') return { status: 'unavailable' };
    if (action === 'prepare_domain') return {
      host: payload.input, prefix: payload.prefix, dnsMode: payload.dnsMode,
      candidates: [{ accountId: 'a', label: '示例账户', zoneId: 'za', status: 'active' }],
      checks: [{ label: '短链接目录', ok: true, level: 'pass', message: '可接入' }], canApply: true,
      plan: { id: 'plan-1', title: '添加域名', steps: ['接入'], warnings: [], expiresAt: new Date(Date.now() + 300000).toISOString() },
    };
    if (action === 'apply_plan') { control.installed = true; return state(); }
    if (action === 'get_click_protection') return { accountId: 'a', status: 'disabled', limit: 100, periodSeconds: 10, checkedAt: new Date().toISOString() };
    throw new Error(`Unexpected action ${action}`);
  },
}));
beforeEach(() => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  control.revived = 0; control.host = 'new.example.com'; control.installed = false;
});
afterEach(() => { cleanup(); vi.useRealTimers(); vi.restoreAllMocks(); });
const advance = async (ms: number) => { await act(async () => { await vi.advanceTimersByTimeAsync(ms); }); };
const reminder = () => screen.queryByRole('dialog', { name: '域名已接入，但有旧短链接重新生效了' });

async function addDomain() {
  render(<App />);
  await screen.findByText('先连接一个域名');
  fireEvent.click(screen.getByRole('button', { name: /^域名管理$/ }));
  fireEvent.click(screen.getAllByRole('button', { name: '添加域名' })[0]);
  const form = screen.getByRole('dialog', { name: '添加域名' });
  fireEvent.change(within(form).getByPlaceholderText('go.example.com'), { target: { value: control.host } });
  fireEvent.change(within(form).getByRole('textbox', { name: /^链接目录/ }), { target: { value: 'visit' } });
  await act(async () => { fireEvent.click(within(form).getByRole('button', { name: '检查并继续' })); });
  await advance(0);
  await act(async () => { fireEvent.click(screen.getByRole('button', { name: '确认并执行' })); });
  await advance(0);
}

it('shows a reminder that stays instead of the usual notice when earlier short links came back', async () => {
  control.revived = 2;
  await addDomain();
  const dialog = reminder()!;
  expect(dialog).toBeTruthy();
  expect(dialog.textContent).toContain('云端还留着 new.example.com 以前的 2 条短链接。这个域名接好以后，访客又能打开它们了。');
  expect(dialog.textContent).toContain('这些短链接在本机的列表里还看不到，所以自动巡检也查不到它们。');
  expect(dialog.textContent).toContain('请到账户「示例账户」的「管理账户」，点「从 Cloudflare 找回配置」，把它们找回本机。找回后不想要的，可以在短链接列表里删掉。');
  expect(screen.queryByText(/域名已接入。现在可以创建第一条短链接/)).toBeNull();
  // Not dismissed by time.
  await advance(30_000);
  expect(reminder()).toBe(dialog);
  // 去找回 opens the account's management window, which has the recovery button.
  fireEvent.click(within(dialog).getByRole('button', { name: '去找回' }));
  expect(reminder()).toBeNull();
  const manage = screen.getByRole('dialog', { name: '账户管理' });
  expect(within(manage).getByRole('button', { name: '从 Cloudflare 找回配置' })).toBeTruthy();
});

it('can be dismissed with 知道了', async () => {
  control.revived = 1;
  await addDomain();
  fireEvent.click(within(reminder()!).getByRole('button', { name: '知道了' }));
  expect(reminder()).toBeNull();
  expect(screen.queryByRole('dialog', { name: '账户管理' })).toBeNull();
});

it('keeps the usual notice when nothing came back', async () => {
  await addDomain();
  expect(reminder()).toBeNull();
  expect(screen.getByText(/域名已接入。现在可以创建第一条短链接/)).toBeTruthy();
});
