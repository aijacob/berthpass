// Remembers origins the widget was refused on, per app, so the dashboard can offer "Allow".
// In memory only: it is a setup hint, not a log.
const blocked = new Map(); // siteId -> Map(origin -> { count, last })

export function noteBlockedOrigin(siteId, origin) {
  let m = blocked.get(siteId);
  if (!m) { m = new Map(); blocked.set(siteId, m); }
  const cur = m.get(origin) || { count: 0, last: 0 };
  m.set(origin, { count: cur.count + 1, last: Date.now() });
  if (m.size > 20) m.delete(m.keys().next().value);
}

export function blockedOrigins(siteId) {
  const m = blocked.get(siteId);
  if (!m) return [];
  return [...m.entries()].map(([origin, v]) => ({ origin, ...v })).sort((a, b) => b.last - a.last).slice(0, 10);
}

export function clearBlockedOrigin(siteId, origin) {
  blocked.get(siteId)?.delete(origin);
}
