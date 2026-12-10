// Dry-run outbox. When DRY_RUN=true nothing leaves the server; messages land
// here and in the log so you can build and test the flow without any accounts.
export const outbox = [];

export function dryRunSend(channel, to, text) {
  const item = { channel, to, text, at: new Date().toISOString() };
  outbox.push(item);
  if (outbox.length > 200) outbox.shift();
  console.log(`[dry-run] ${channel} -> ${to}: ${text}`);
  return { id: 'dry_' + Date.now(), dryRun: true };
}
