import { test } from '../src/no-js.js';
import { APPS, CEREMONY } from './targets.js';

// ADR-020 §5 criterion 5: a ceremony page works with JavaScript off. Each ceremony page and state
// is opened with JavaScript off, and each flow in flows/ is run so; every page they reach must
// show its heading, post each form to the origin with the step's CSRF input, request nothing
// from another origin and hold no inline script. A page that needs JavaScript (`requiresJs`, a
// passkey, the wallet's QR code or a bot challenge) is skipped here; the size suite still
// measures it.
for (const target of CEREMONY.noJs) {
  test.describe(() => {
    // The context's own locale: a page's Accept-Language header loses to it.
    if (target.locale !== undefined) test.use({ locale: target.locale });
    test(`${target.id} (${target.path})`, async ({ noJs }) => {
      await noJs.visit(target.url, target.id);
    });
  });
}

for (const target of CEREMONY.skipped) {
  test(`${target.id} (${target.path})`, () => {
    test.skip(true, `requiresJs: it needs JavaScript for ${target.requiresJsFor}`);
  });
}

for (const flow of CEREMONY.flows) {
  test(`flow ${flow.name} (${flow.page})`, async ({ noJs }) => {
    const app = APPS.find((candidate) => flow.page.startsWith(`${candidate.project}/`));
    if (!app) throw new Error(`flows/${flow.name}.json: no app of this run serves ${flow.page}`);
    await noJs.run(flow, new URL(app.server.url).origin);
  });
}
