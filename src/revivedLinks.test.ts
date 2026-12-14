import { expect, it } from 'vitest';
import { revivedBatchReason, revivedLinkCount } from './revivedLinks';

// The backend's pending record, word for word (a journal id in the brackets).
const note = (host: string, count: number) =>
  `添加域名 ${host} (j-1)：云端还留着这个主机名以前的 ${count} 条短链接，现在重新生效了，本机列表里还看不到。请到该账户的「管理账户」点「从 Cloudflare 找回配置」把它们找回来`;

it('reads the count of revived links from the pending record of that host', () => {
  expect(revivedLinkCount([note('go.example.com', 2)], 'go.example.com')).toBe(2);
  expect(revivedLinkCount(['其他记录', note('go.example.com', 12)], 'GO.example.com ')).toBe(12);
});

it('ignores other hosts, a record without the note and changed wording', () => {
  expect(revivedLinkCount([note('go.example.com', 2)], 'example.com')).toBeNull();
  expect(revivedLinkCount([note('other.example.com', 2)], 'go.example.com')).toBeNull();
  expect(revivedLinkCount(['添加域名 go.example.com (j-1)'], 'go.example.com')).toBeNull();
  // The refusal the backend gives when the links use another directory is an error, not this note.
  expect(revivedLinkCount(['添加域名 go.example.com (j-1)：云端还留着这个主机名以前的 2 条短链接，它们用的链接目录是「old」。'], 'go.example.com')).toBeNull();
  expect(revivedLinkCount(['添加域名 go.example.com (j-1)：云端有 2 条旧短链接'], 'go.example.com')).toBeNull();
  expect(revivedLinkCount([note('go.example.com', 0)], 'go.example.com')).toBeNull();
  expect(revivedLinkCount(undefined, 'go.example.com')).toBeNull();
});

it('says in a batch row what came back and where to recover it', () => {
  expect(revivedBatchReason(3)).toBe('云端还留着这个域名以前的 3 条短链接，现在访客又能打开它们了，本机列表里还看不到。请到这个账户的「管理账户」点「从 Cloudflare 找回配置」把它们找回来。');
});
