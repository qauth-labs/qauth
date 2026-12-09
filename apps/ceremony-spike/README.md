# ceremony-spike

The stack spike of [ADR-020 §6](../../docs/adr/020-ui-surfaces-and-acceptance-criteria.md#6-stack)
(#471): does a ceremony page on TanStack Start work without JavaScript, and with no inline script,
under the static policy the proxy sets on `/ui/*` (ADR-019 Decision 5)? The result, and the
decision it led to, is the "Spike result" section of ADR-020 §6. This app is a fixture, not the
ceremony app: it ships nowhere and has no image.

What it holds:

- `src/`: the fixture. An identifier step, a password step with its error, a wallet QR page whose
  poller is a file from the origin, and one React Aria `Checkbox` and `Select`. The forms are plain
  `<form method="post">` with the step's CSRF value, posting to the Interaction API.
- `src/server.tsx`: the render that writes no inline script. Start's own handler writes two, for
  hydration; the app runs it only when `SPIKE_HYDRATION=on`, to measure them.
- `harness/`: a stub Interaction API and client, a proxy that sets the policy, strips QAuth's
  cookies and collects CSP reports, and a parser that lists every inline script and style in the
  HTML a server sent.
- `e2e/`: the Playwright checks in Chromium, JavaScript off and on, behind the proxy. They print
  what they measure (`[spike] …`) and attach it to the report.

Two copies of the app run behind the proxy. `static` renders on the server only and never
hydrates; `hydrate` is Start's default, with `<Scripts />`. A third proxy adds `form-action 'self'`
to the policy, as #575 plans it. A third copy, `transform`, renders no `<Scripts />` but answers
through Start's own handler, to show the inline script that handler writes by itself.

## Run it

```bash
pnpm exec playwright install chromium-headless-shell   # once, for the pinned Playwright
pnpm exec nx run ceremony-spike:e2e
```

The unit tests (the parser, the proxy's headers, the contract constants) run with the workspace's
tests: `pnpm exec nx run ceremony-spike:test`. CI runs those, not the browser checks.

To look at the pages, build and start the servers, then open `http://localhost:4710/authorize`
(server-only), `:4720` (hydrating) or `:4710/ui/aria`. The stub's password is
`correct horse battery staple`.

```bash
pnpm exec nx run ceremony-spike:build
node apps/ceremony-spike/harness/serve.mts
```

The ports start at 4710; set `SPIKE_PORT_BASE` to move them.
