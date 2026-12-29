import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { expect, type Page } from '@playwright/test';

import { type Budget, parseFlow } from '../src/ceremony.js';
import { test } from '../src/no-js.js';
import { UI_CHECKS_ROOT } from '../src/registry.js';
import { checkSize } from '../src/size.js';
import {
  type CeremonyFixture,
  type CeremonyFixtureOptions,
  FIXTURE_INTERACTION,
  startCeremonyFixture,
  THIRD_PARTY,
} from './ceremony-fixture.js';

/**
 * The ceremony checks' own tests (#572, ADR-020 §5 criterion 5), on a fixture realm origin
 * (`ceremony-fixture.ts`): a password step that posts to a stub Interaction API, and the defect
 * pages of fixtures/ceremony/. Each check is shown to fail on the defect it is for, and the
 * fixture password flow to pass with JavaScript off.
 */
const FLOW = parseFlow(
  readFileSync(join(UI_CHECKS_ROOT, 'fixtures/flows/password.json'), 'utf8'),
  'password'
);
const STEP_PAGE = `/ui/interaction/${FIXTURE_INTERACTION}`;

/** The budget the stack spike's password page set (ADR-020 §6): 52 KiB, 1 KiB of script, 6 requests. */
const SPIKE_BUDGET: Budget = {
  transferBytes: 53_248,
  scriptBytes: 1024,
  requests: 6,
};

/** Runs `body` against a fixture origin of its own, closed afterwards. */
async function withFixture(
  options: CeremonyFixtureOptions,
  body: (fixture: CeremonyFixture) => Promise<void>
): Promise<void> {
  const fixture = await startCeremonyFixture(options);
  try {
    await body(fixture);
  } finally {
    await fixture.close();
  }
}

/** The message a check fails with; fails the test when the check passes. */
async function failureOf(check: Promise<unknown>): Promise<string> {
  try {
    await check;
  } catch (error) {
    return (error as Error).message;
  }
  throw new Error('the check passed, and it should have failed');
}

/** Answers every request to the made-up third party, so no name lookup leaves the machine. */
async function stubThirdParty(page: Page): Promise<void> {
  await page.route(`${THIRD_PARTY}/**`, (route) =>
    route.fulfill({ status: 200, contentType: 'text/plain', body: '' })
  );
}

test.describe('the no-JavaScript fixture', () => {
  test('runs no script of the page', async ({ noJs, page }) => {
    await withFixture({}, async ({ origin }) => {
      await noJs.page.goto(`${origin}/ui/passkey`);
      await expect(noJs.page.getByText('JavaScript is off.')).toBeVisible();
      // The same page with JavaScript on: its script runs.
      await page.goto(`${origin}/ui/passkey`);
      await expect(page.getByText('JavaScript is on.')).toBeVisible();
    });
  });
});

test.describe('the fixture password flow, with JavaScript off', () => {
  test('passes: a wrong password brings the step back, the right one signs in', async ({
    noJs,
  }) => {
    await withFixture({}, async (fixture) => {
      await noJs.run(FLOW, fixture.origin);
      // Each answer reached the stub with the step's CSRF value, and the error came back.
      expect(fixture.answers).toEqual(['wrong-password', 'signed-in']);
    });
  });

  test("fails once the form's action is removed", async ({ noJs }) => {
    const editPasswordPage = (html: string) =>
      html.replace(/ action="[^"]*"/, '');
    await withFixture({ editPasswordPage }, async (fixture) => {
      const message = await failureOf(noJs.run(FLOW, fixture.origin));
      expect(message).toContain(
        'flows/password.json, step 1 (goto /ui/interaction/'
      );
      expect(message).toContain(
        'form 1 has no action: without JavaScript it posts to the page'
      );
      expect(fixture.answers).toEqual([]);
    });
  });

  test('fails a form without the CSRF input', async ({ noJs }) => {
    const editPasswordPage = (html: string) =>
      html.replace(/<input type="hidden" name="csrf"[^>]*>/, '');
    await withFixture({ editPasswordPage }, async (fixture) => {
      const message = await failureOf(noJs.run(FLOW, fixture.origin));
      expect(message).toContain('carries no "csrf" input');
    });
  });

  test('fails a form without a method, or one that sends GET', async ({
    noJs,
  }) => {
    for (const [method, expected] of [
      ['', 'has no method'],
      [' method="get"', 'has method "get": an answer is a POST'],
    ] as const) {
      const editPasswordPage = (html: string) =>
        html.replace(' method="post"', method);
      await withFixture({ editPasswordPage }, async (fixture) => {
        expect(await failureOf(noJs.run(FLOW, fixture.origin))).toContain(
          expected
        );
      });
    }
  });

  test('fails a form that posts to another origin', async ({ noJs }) => {
    const editPasswordPage = (html: string) =>
      html.replace(
        / action="[^"]*"/,
        ' action="http://third-party.test/answer"'
      );
    await withFixture({ editPasswordPage }, async (fixture) => {
      const message = await failureOf(noJs.run(FLOW, fixture.origin));
      expect(message).toContain(
        `posts to http://third-party.test/answer, off ${fixture.origin}`
      );
    });
  });

  test('fails a flow whose answer the server fails', async ({ noJs }) => {
    // The flow up to its first answer, with no expect after it.
    const flow = { ...FLOW, steps: FLOW.steps.slice(0, 3) };
    await withFixture({ failAnswers: true }, async (fixture) => {
      const message = await failureOf(noJs.run(flow, fixture.origin));
      expect(message).toContain(
        'flows/password.json, step 3 (submit "Sign in")'
      );
      expect(message).toContain(
        'answered 500: a page of the ceremony answers 2xx'
      );
      expect(fixture.answers).toEqual(['failed']);
    });
  });

  test('fails a form that posts elsewhere on the origin than to the Interaction API', async ({
    noJs,
  }) => {
    const editPasswordPage = (html: string) =>
      html.replace(/ action="[^"]*"/, ' action="/ui/collect"');
    await withFixture({ editPasswordPage }, async (fixture) => {
      const message = await failureOf(noJs.run(FLOW, fixture.origin));
      expect(message).toContain(
        'posts to /ui/collect, which is no operation of the Interaction API a form answers ' +
          '(/interaction/v1-rc.0/{interactionId}/answer, /interaction/v1-rc.0/{interactionId}/cancel, ' +
          '/interaction/v1-rc.0/{interactionId}/locale)'
      );
      expect(fixture.answers).toEqual([]);
    });
  });

  test('fails a CSRF input that is not hidden, or holds no CSRF value', async ({
    noJs,
  }) => {
    for (const [edit, expected] of [
      [
        (html: string) =>
          html.replace('type="hidden" name="csrf"', 'type="text" name="csrf"'),
        'is of type "text", not hidden',
      ],
      [
        (html: string) =>
          html.replace(/name="csrf" value="[^"]*"/, 'name="csrf" value="x"'),
        'is not a CSRF value of the contract',
      ],
    ] as const) {
      await withFixture({ editPasswordPage: edit }, async (fixture) => {
        expect(await failureOf(noJs.run(FLOW, fixture.origin))).toContain(
          expected
        );
      });
    }
  });
});

test.describe('the no-JavaScript visit', () => {
  test('passes the fixture password step', async ({ noJs }) => {
    await withFixture({}, async ({ origin }) => {
      await noJs.visit(`${origin}${STEP_PAGE}`, 'fixture/password');
    });
  });

  test('fails a page that requests another origin', async ({ noJs }) => {
    await stubThirdParty(noJs.page);
    await withFixture({}, async ({ origin }) => {
      const message = await failureOf(
        noJs.visit(`${origin}/ui/third-party`, 'fixture/third-party')
      );
      expect(message).toContain(
        `requests http://third-party.test/style.css, off ${origin}`
      );
      expect(message).toContain(
        `requests http://third-party.test/pixel.png, off ${origin}`
      );
    });
  });

  test('fails a page that sends the browser to another origin', async ({
    noJs,
  }) => {
    await withFixture({}, async ({ origin, elsewhere }) => {
      const message = await failureOf(
        noJs.visit(`${origin}/ui/leaves`, 'fixture/leaves')
      );
      expect(message).toContain(
        `lands on ${elsewhere}/ui/signed-in, off ${origin}`
      );
      expect(message).toContain(
        `sends the browser to ${elsewhere}/ui/signed-in, off ${origin}`
      );
    });
  });

  test('fails inline script, and leaves a data block alone', async ({
    noJs,
  }) => {
    await withFixture({}, async ({ origin }) => {
      const message = await failureOf(noJs.visit(`${origin}/ui/inline-script`));
      expect(message).toContain(
        'an inline <script>: "document.documentElement.dataset.inline'
      );
      expect(message).toContain(
        'an event handler, <button onclick="history.back()">'
      );
      expect(message).not.toContain('a data block');
    });
  });

  test('fails a page that shows a stack, SQL, a secret or a raw error message', async ({
    noJs,
  }) => {
    await withFixture({}, async ({ origin }) => {
      const message = await failureOf(noJs.visit(`${origin}/ui/leaky`));
      expect(message).toContain(
        'shows a stack frame: "at resolveClient (/app/dist/main.js:1203:17)"'
      );
      expect(message).toContain("shows an error's raw message");
      expect(message).toContain('shows SQL: "SELECT * FROM"');
      expect(message).toContain('shows a client secret');
    });
  });

  test('fails a page that a script draws, or shows', async ({ noJs }) => {
    await withFixture({}, async ({ origin }) => {
      for (const page of ['script-drawn', 'hidden-until-script']) {
        const message = await failureOf(noJs.visit(`${origin}/ui/${page}`));
        expect(message, page).toContain('shows no <h1> with JavaScript off');
      }
    });
  });
});

test.describe('the size check, JavaScript on', () => {
  test.use({ bypassCSP: true });

  test('passes the password step within the budget the spike set', async ({
    page,
  }) => {
    await withFixture({}, async ({ origin }) => {
      const size = await checkSize(page, `${origin}${STEP_PAGE}`, {
        id: 'fixture/password',
        budget: SPIKE_BUDGET,
      });
      expect(size.requests).toBe(2);
      expect(size.scriptBytes).toBe(0);
      expect(size.transferBytes).toBeGreaterThan(0);
    });
  });

  test('fails a page over its budget, naming the page, the size and the budget', async ({
    page,
  }) => {
    await withFixture({}, async ({ origin }) => {
      const message = await failureOf(
        checkSize(page, `${origin}${STEP_PAGE}`, {
          id: 'fixture/password',
          budget: { transferBytes: 500, scriptBytes: 0, requests: 1 },
        })
      );
      expect(message).toMatch(
        /fixture\/password transfers [\d,]+ bytes, over its budget of 500 bytes in size-budget\.json/
      );
      expect(message).toContain(
        'fixture/password makes 2 requests, over its budget of 1'
      );
    });
  });

  test('measures a page that needs JavaScript, its script included', async ({
    page,
  }) => {
    await withFixture({}, async ({ origin }) => {
      const size = await checkSize(page, `${origin}/ui/passkey`, {
        id: 'fixture/passkey',
        budget: SPIKE_BUDGET,
      });
      expect(size.scriptBytes).toBeGreaterThan(0);
      const message = await failureOf(
        checkSize(page, `${origin}/ui/passkey`, {
          id: 'fixture/passkey',
          budget: { ...SPIKE_BUDGET, scriptBytes: 10 },
        })
      );
      expect(message).toMatch(
        /fixture\/passkey transfers [\d,]+ bytes of script, over its budget of 10 bytes/
      );
    });
  });

  test('fails a page that requests another origin', async ({ page }) => {
    await stubThirdParty(page);
    await withFixture({}, async ({ origin }) => {
      const message = await failureOf(
        checkSize(page, `${origin}/ui/third-party`, {
          id: 'fixture/third-party',
          budget: SPIKE_BUDGET,
        })
      );
      expect(message).toContain(
        `requests http://third-party.test/pixel.png, off ${origin}`
      );
    });
  });

  test('fails a page that sends the browser to another origin', async ({
    page,
  }) => {
    await withFixture({}, async ({ origin, elsewhere }) => {
      const message = await failureOf(
        checkSize(page, `${origin}/ui/leaves`, {
          id: 'fixture/leaves',
          budget: SPIKE_BUDGET,
        })
      );
      expect(message).toContain(
        `lands on ${elsewhere}/ui/signed-in, off ${origin}`
      );
      expect(message).toContain(
        `sends the browser to ${elsewhere}/ui/signed-in, off ${origin}`
      );
    });
  });

  test("checks the forms of a page that needs JavaScript, a <noscript> one's included", async ({
    page,
  }) => {
    await withFixture({}, async ({ origin }) => {
      const message = await failureOf(
        checkSize(page, `${origin}/ui/noscript-form`, {
          id: 'fixture/noscript-form',
          budget: SPIKE_BUDGET,
        })
      );
      expect(message).toContain(
        `in the HTML, form 1 (action "${THIRD_PARTY}/collect") posts to ${THIRD_PARTY}/collect, off ${origin}`
      );
      expect(message).toContain('has method "get": an answer is a POST');
    });
  });

  test('fails inline script in the HTML the server sent', async ({ page }) => {
    await withFixture({}, async ({ origin }) => {
      const message = await failureOf(
        checkSize(page, `${origin}/ui/inline-script`, {
          id: 'fixture/inline',
          budget: SPIKE_BUDGET,
        })
      );
      expect(message).toContain('the HTML holds an inline <script>');
      expect(message).toContain(
        'the HTML holds an event handler, <button onclick='
      );
    });
  });
});
