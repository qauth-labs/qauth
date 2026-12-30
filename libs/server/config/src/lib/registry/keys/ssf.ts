import { defineKeys } from '../types';

/**
 * The Shared Signals Framework transmitter (ADR-018 §3, ADR-019 Decision 8,
 * issue #410): the keys of `ssfEnvSchema`.
 *
 * `advanced`: the transmitter is experimental, and its surface, the mapping
 * of QAuth's security events to SSF events (#540) included, may still change
 * in a minor release.
 */
export const SSF_KEYS = defineKeys([
  {
    name: 'SSF_TRANSMITTER_ENABLED',
    tier: 'advanced',
    role: 'deployment',
    digest: 'shared',
    owner: 'events',
    default: 'false',
    since: '0.2.0',
    docs: 'Turn the Shared Signals Framework transmitter on (`/.well-known/ssf-configuration`, stream management under `/ssf/`, push and poll delivery of Security Event Tokens) for each realm whose `ssf_transmitter_enabled` is also on.',
  },
  {
    name: 'SSF_POLL_MAX_WAITING',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'events',
    default: '200',
    since: '0.4.1',
    docs: 'How many polls of SSF poll streams may wait for an event in one process, 0 to 10000; a poll over it is answered at once with what waits for it, and none is refused.',
  },
]);
