// When a domain is added again while the cloud still holds short links from its earlier use,
// those links work again for visitors at once, but this computer does not list them. The
// backend then keeps the "添加域名 <host> (...)" pending record with a fixed note, e.g.
// 「…：云端还留着这个主机名以前的 2 条短链接，现在重新生效了，本机列表里还看不到。…」.

const NOTE = /云端还留着这个主机名以前的 (\d+) 条短链接，现在重新生效了/;

/**
 * How many earlier short links came back with `host`, read from its pending "添加域名" record;
 * null when there is no such record or its wording is not recognized (then nothing special is shown).
 */
export function revivedLinkCount(pendingOperations: readonly string[] | undefined, host: string): number | null {
  const wanted = `添加域名 ${host.trim().toLowerCase()} `;
  for (const entry of pendingOperations || []) {
    if (!entry.toLowerCase().startsWith(wanted)) continue;
    const match = NOTE.exec(entry);
    const count = match ? Number(match[1]) : NaN;
    if (Number.isSafeInteger(count) && count > 0) return count;
  }
  return null;
}

/** The line a batch row shows after 已接入. */
export function revivedBatchReason(count: number) {
  return `云端还留着这个域名以前的 ${count} 条短链接，现在访客又能打开它们了，本机列表里还看不到。请到这个账户的「管理账户」点「从 Cloudflare 找回配置」把它们找回来。`;
}
