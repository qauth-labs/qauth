// The admin listener's relay (compose.examples.yml). The admin API listens on
// loopback inside the auth-server container: a production server serves it
// over plain http only there. This process shares that container's network,
// listens on RELAY_PORT on every address, and pipes each connection to the
// listener unchanged, so the published port reaches it. QAuth checks every
// admin call's DPoP proof against ADMIN_API_BASE_URL, never against the
// address a request came in by. The relay does undo what the loopback rule is
// for: every container on the Compose network, and the host's loopback, reach
// the admin API over plain http. That is acceptable for this throwaway stack
// only; never relay or publish a real server's admin listener this way.
import { createConnection, createServer } from 'node:net';

const listen = Number(process.env.RELAY_PORT ?? 3003);
const target = Number(process.env.ADMIN_API_PORT ?? 3002);

createServer((inbound) => {
  const outbound = createConnection({ host: '127.0.0.1', port: target });
  inbound.pipe(outbound).pipe(inbound);
  inbound.on('error', () => outbound.destroy());
  outbound.on('error', () => inbound.destroy());
}).listen(listen, '0.0.0.0', () => {
  console.log(`admin relay: 0.0.0.0:${listen} -> 127.0.0.1:${target}`);
});
