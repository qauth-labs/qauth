# Reference reverse proxy

The reference nginx configuration for QAuth (ADR-019 Decisions 1, 5 and 8). It routes every realm
host to the auth server and `/ui/*` on the same host to the ceremony app, strips QAuth's cookies
there, sets the ceremony pages' security headers, overwrites the forwarded headers, answers 421 for
any other host and 404 for `/metrics` and `/internal/*`, and limits how many requests one client has
open and how long it may take.

The checklist, the rules, the file layout and how to run it are in the operator docs:
[Run QAuth behind a reverse proxy](https://docs.qauth.dev/operate/reverse-proxy/)
(`apps/docs-site/src/content/docs/operate/reverse-proxy.md`).

- `nginx.conf` and `qauth/` are QAuth's rules. Do not edit them. `qauth/realm.conf` serves a realm
  host, `qauth/default-server.conf` answers any other host, and `qauth/challenge.conf` serves a
  hosted bot challenge's challenge host (#1021).
- `site/` holds the three files you edit: the upstream addresses, the realm hosts and a hosted bot
  challenge's challenge host, the provider's script hosts it alone allows and the realm origins
  that may frame it (empty by default). `test/site-0.4.0/` is a frozen copy of the directory as
  0.4.0 shipped it: an operator's copy must keep working, and the suite starts nginx with it.
- `docker-compose.yml` at the root runs this configuration as the `proxy` service:
  `docker compose --profile proxy up -d`, with your copies of `site/` in `proxy/site/` and the
  certificate in `proxy/certs/`. Its `realm-origin` service, which `docker compose up` starts, runs
  the same rules over plain http on `http://localhost:3000`, with the two files of `deploy/local/`
  in place of the TLS servers.
- `scripts/check-proxy.mjs <base-url>` checks a deployment's `/ui/*` rules from outside.
- `test/` runs this configuration, unchanged, in two suites (both need Docker and `openssl`):
  - in front of stub upstreams: `pnpm nx run reference-proxy:test-integration`;
  - in front of the ceremony-app image, a hostile stub app and stacks with one rule taken out
    (#575): `pnpm nx run reference-proxy:proxy-headers`, which builds the image unless
    `QAUTH_CEREMONY_APP_IMAGE` names one. CI's `proxy-headers` job runs it.
