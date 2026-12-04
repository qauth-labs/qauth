# Crypto inventory

Every use of RSA and elliptic-curve cryptography in QAuth, what it exposes, and what replaces it
(ADR-005). This file starts with the TLS rows (#1188). The inventory of every other use, from
token signing to WebAuthn and release signing, is #1189.

There are two kinds of exposure, and they need different fixes:

- **Confidentiality, retroactive.** Key exchange and encryption. Traffic recorded today can be
  decrypted once the key exchange breaks ("harvest now, decrypt later"). Only this kind hurts data
  that already exists, so these rows come first.
- **Authenticity, from the day forgery works.** Signatures, certificates included. A forged
  certificate is a problem only once someone can forge one, but a key or an anchor is exposed for
  as long as it is trusted.

Rows are ordered: retroactive confidentiality first, then long-lived signing keys, then the rows
QAuth does not control.

## TLS key exchange

Confidentiality, retroactive. The replacement is the hybrid group X25519MLKEM768 (IANA TLS
Supported Groups `0x11EC`): X25519 with ML-KEM-768 ([FIPS 203](https://csrc.nist.gov/pubs/fips/203/final)).
QAuth's group lists are in `libs/core/crypto/src/lib/tls-key-exchange.ts:37` (internal) and
`libs/core/crypto/src/lib/tls-key-exchange.ts:61` (every other connection). The server refuses to
start on an OpenSSL without the hybrid group (`apps/auth-server/src/app/tls-key-exchange.ts:63`).

| Connection                                                                        | Classical group today                                                                  | Who controls it                             | Where                                                                                                                                                       | State                                                                               | Blocker                                                           | Issue                |
| --------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------- | ------------------------------------------- | ----------------------------------------------------------------------------------------------------------------------------------------------------------- | ----------------------------------------------------------------------------------- | ----------------------------------------------------------------- | -------------------- |
| Internal mTLS listener and its client (#496)                                      | None: X25519MLKEM768 alone. X25519 only with `INTERNAL_TLS_ALLOW_X25519_DOWNGRADE`     | QAuth, both ends                            | `apps/auth-server/src/app/internal/tls-files.ts:90`, `apps/auth-server/src/app/internal/listener.ts:507`, `apps/auth-server/src/app/internal/client.ts:280` | Pinned                                                                              | A metrics scraper without ML-KEM needs the downgrade              | #1188                |
| KMS key adapter (the unwrapped data key comes back over this connection)          | X25519 or a NIST curve when the endpoint lacks ML-KEM                                  | QAuth offers; the KMS endpoint chooses      | `libs/keys/aws-kms/src/lib/kms-client.ts:61`                                                                                                                | Hybrid preferred; a classical answer is a provider warning                          | None known                                                        | #1188                |
| Vault key adapter (the unwrapped data key comes back over this connection)        | X25519 or a NIST curve when Vault lacks ML-KEM                                         | QAuth offers; the operator's Vault chooses  | `libs/keys/vault/src/lib/https-transport.ts:110`                                                                                                            | Hybrid preferred; a classical answer is a provider warning                          | Vault's TLS library                                               | #1188                |
| Egress: webhooks, client metadata, upstream OpenID Connect, JWKS and status lists | X25519 or a NIST curve when the remote server lacks ML-KEM                             | QAuth offers; the remote server chooses     | `libs/server/egress/src/lib/exchange.ts:150`, `libs/server/egress/src/lib/exchange.ts:333`                                                                  | Hybrid preferred; each connection counted in `qauth_egress_tls_key_exchanges_total` | Remote servers QAuth does not control                             | #1188                |
| PostgreSQL                                                                        | `X25519:prime256v1`, PostgreSQL 18's default `ssl_groups`; one curve on 17 and earlier | QAuth offers; the operator's server chooses | `apps/auth-server/src/app/tls-key-exchange.ts:65` (process default), `libs/infra/db/src/lib/db.ts:89` (logged)                                              | Hybrid preferred; needs `ssl_groups` with X25519MLKEM768 on PostgreSQL 18           | PostgreSQL 17 and earlier cannot negotiate it                     | None needed in QAuth |
| Redis (`rediss://`)                                                               | X25519 or a NIST curve when the server's TLS library lacks ML-KEM                      | QAuth offers; the operator's server chooses | `libs/infra/cache/src/lib/redis.ts:91`, `libs/infra/cache/src/lib/redis.ts:102` (logged)                                                                    | Hybrid preferred                                                                    | The server's TLS library                                          | None needed in QAuth |
| SMTP relay                                                                        | X25519 or a NIST curve when the relay lacks ML-KEM                                     | QAuth offers; the relay chooses             | `libs/server/email/src/lib/providers/smtp.provider.ts:50`                                                                                                   | Hybrid preferred; not recorded: the mail library exposes no socket                  | Recording needs a socket from the mail library                    | #1210 (recording)    |
| Other library clients, such as the OpenTelemetry exporter                         | X25519 or a NIST curve when the collector lacks ML-KEM                                 | QAuth's process default                     | `apps/auth-server/src/app/tls-key-exchange.ts:65`                                                                                                           | Hybrid preferred                                                                    | The collector's TLS library                                       | None needed in QAuth |
| TLS terminator in front of the public and admin listeners                         | Whatever the operator configures                                                       | The operator                                | `deploy/reference/proxy/nginx.conf:38` (reference configuration only)                                                                                       | Documented: the TLS key exchange operator guide                                     | Browsers and clients without ML-KEM fall back to classical groups | None needed in QAuth |

## TLS certificates

Authenticity, not retroactive: a forged certificate lets an attacker impersonate a server or a
peer from the day forgery works, but it does not expose traffic recorded before. The replacement is
an ML-DSA ([FIPS 204](https://csrc.nist.gov/pubs/fips/204/final)) certificate, or a composite of
ML-DSA and the classical algorithm.

| Certificate                                                               | Algorithm today                 | Who controls it                   | Where                                                                                    | Replacement                              | Blocker                                                                                            | Issue                             |
| ------------------------------------------------------------------------- | ------------------------------- | --------------------------------- | ---------------------------------------------------------------------------------------- | ---------------------------------------- | -------------------------------------------------------------------------------------------------- | --------------------------------- |
| Internal mTLS certificates, server and peers (#496)                       | The operator's CA: ECDSA or RSA | The operator's internal CA        | `apps/auth-server/src/app/internal/tls-files.ts:85` (read from `INTERNAL_TLS_CERT_PATH`) | ML-DSA certificates from the internal CA | ML-DSA in TLS 1.3 handshakes is still an IETF draft; support in the operator's CA and mesh tooling | Missing                           |
| TLS terminator's certificate for the public and admin listeners           | Web PKI: ECDSA or RSA           | The operator and a public CA      | `deploy/reference/proxy/site/realms.conf:13` (reference configuration only)              | ML-DSA or composite Web PKI certificates | No publicly trusted CA issues them, and browsers do not accept them yet                            | None: waits on the Web PKI        |
| Certificates of remote servers reached by egress, and of backing services | ECDSA or RSA                    | The remote server or the operator | QAuth does not hold the key                                                              | ML-DSA certificates                      | The remote side's PKI                                                                              | None: QAuth does not hold the key |
