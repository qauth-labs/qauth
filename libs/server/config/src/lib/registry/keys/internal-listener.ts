import { defineKeys } from '../types';

/**
 * The internal listener (ADR-019 Decision 8, issue #496): the keys of
 * `internalListenerEnvSchema`. Advanced keys: the distributed deployment they
 * wire is outside ADR-018 §5's documented subset. Its TLS files are the
 * service roles' (`service-roles.ts`).
 */
export const INTERNAL_LISTENER_KEYS = defineKeys([
  {
    name: 'INTERNAL_HOST',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'server',
    default: '127.0.0.1',
    since: '0.2.0',
    docs: "The address the internal listener binds to, loopback by default; the listener runs on a process whose `SERVICE_ROLES` holds `signer` but not every role, for the other roles' calls to the signer service, and on every process while `METRICS_ENABLED` is on, for the metrics scraper (`GET /internal/metrics`), and serves mutual TLS only, except on a single process without the internal TLS files, where it serves plain HTTP on a loopback address only.",
  },
  {
    name: 'INTERNAL_PORT',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'server',
    default: '3443',
    since: '0.2.0',
    docs: "The TCP port the internal listener binds to; it must differ from `PORT` and from `ADMIN_API_PORT` where the admin API's listener runs.",
  },
  {
    name: 'INTERNAL_PEER_ROLES',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'server',
    default: null,
    since: '0.2.0',
    docs: 'A JSON object from a subject alternative name of a peer\'s certificate, a URI such as a SPIFFE ID or a DNS name, to the service role the peer calls the internal listener as, or to `metrics` for a metrics scraper, which may read `GET /internal/metrics` only, such as `{"spiffe://example.org/qauth/web":"web","spiffe://example.org/prometheus":"metrics"}`; the listener answers `403` to a peer whose certificate names no SAN here, and to one whose role a route\'s module does not admit; `signer` is refused, as the signer never calls as a peer, and with the internal TLS files the listener refuses to start without one.',
  },
  {
    name: 'INTERNAL_TLS_ALLOW_X25519_DOWNGRADE',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'server',
    default: 'false',
    since: '0.2.10',
    docs: 'A downgrade: let the internal listener and the internal client fall back to the classical X25519 key exchange with a peer that cannot do the hybrid post-quantum X25519MLKEM768, such as a metrics scraper built without ML-KEM; off, internal traffic is X25519MLKEM768 only and such a peer fails the handshake, and on, traffic recorded from that peer can be decrypted once X25519 is broken.',
  },
  {
    name: 'INTERNAL_TLS_DENIED_CERTIFICATES',
    tier: 'advanced',
    role: 'deployment',
    digest: 'node',
    owner: 'server',
    default: null,
    since: '0.4.2',
    docs: "A comma-separated list of the SHA-256 fingerprints of certificates to refuse before they expire, such as one whose key may have leaked, each as `openssl x509 -fingerprint -sha256` prints it, with or without colons and in either case; the internal listener gives a peer that presents one no role and answers `403`, and a process sends no call to a signer service that presents one, and fails its `/ready` meanwhile; only the peer's own certificate is compared, not its CA's, and the list is read at start, so set it on every process and restart each.",
  },
]);
