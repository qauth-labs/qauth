# consoles-e2e

The docs page [Consoles](https://docs.qauth.dev/operate/consoles/)
(`apps/docs-site/src/content/docs/operate/consoles.md`), run as an operator follows it (#1601).

The suite copies the checkout to an empty directory and runs every `bash` block under "Set both up
on one machine", in order and as the page shows it. Then it does the page's last steps in headless
Chromium, whose virtual authenticator is the device that holds the passkey. It checks that:

- with no switch in `.env`, `docker compose config` shows each one on the auth server with no value,
  and with the page's settings it shows theirs;
- the admin API answers inside the consoles' network namespace, refuses a connection from another
  container, and is behind no published port;
- the printed link enrols the first admin's passkey;
- that passkey signs the admin in to the admin console, whose overview shows the operator realm as
  the admin API returned it;
- the same account signs in to the account console, and stays signed in to the admin console;
- on the same stack, the commands of the SDK pages that send a file into the auth server's container
  work as shown (#1844): [the resource guard](https://docs.qauth.dev/sdks/resource-guard/) registers
  its client, and [the admin SDK](https://docs.qauth.dev/sdks/admin/) creates its service account.

So a command, a setting or a button that stops working fails here, and so does a page that no longer
says what to do. Edit the page's commands as you would edit a script.

## Running it

```bash
pnpm exec playwright install chromium-headless-shell   # once: the browser it pins
pnpm nx run consoles-e2e:test-integration
```

It needs Docker with Compose 2.24.4 or newer and `openssl`. It builds the images from source, which
takes some minutes the first time. `docker-compose.yml` names its containers and publishes ports 3000
to 3004, 5432 and 6379, so the run stops at once, and changes nothing, when one of those is in use:
stop your own stack first. It has a Compose project of its own (`qauth-consoles-e2e`), which it
removes at the end with its volumes. `QAUTH_E2E_KEEP=1` leaves it running and prints its directory.

Without Docker the suite skips, and on CI it fails. CI's `integration` job runs it on its first
shard, when a pull request changes a file among the target's inputs (`project.json`), and prints what
the run did, with the output of the SDK pages' commands: the suite records it in
`dist/consoles-e2e/run.log`.

`pnpm nx test consoles-e2e` runs the project's unit tests, which need no Docker: the reader of the
pages' commands, on the pages themselves, and `scripts/console-clients.mjs`.
