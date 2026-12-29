/**
 * Every inline script in the server-rendered HTML of every spike page, in
 * both set-ups (#471): the parser (`harness/inline-code.mts`) runs over the
 * bytes the server sent, not the DOM after it.
 */
import { expect, type Page, type Response, test } from '@playwright/test';

import { listInlineCode, type PageCode } from '../harness/inline-code.mts';
import { ORIGINS, PORTS, record, type Setup, startSignIn } from './support';

test.use({ javaScriptEnabled: false });

/** The HTML of the next ceremony page the browser loads after `act`. */
async function nextPage(
  page: Page,
  act: () => Promise<unknown>
): Promise<string> {
  const loaded = page.waitForResponse(
    (r: Response) =>
      r.request().isNavigationRequest() &&
      r.request().method() === 'GET' &&
      /\/ui\//.test(new URL(r.url()).pathname)
  );
  await act();
  return (await loaded).text();
}

async function pagesOf(
  page: Page,
  setup: Setup
): Promise<Record<string, PageCode>> {
  const origin = ORIGINS[setup];
  const identifier = await nextPage(page, () => startSignIn(page, setup));
  await page.getByLabel('Email or username').fill('alice@example.com');
  const password = await nextPage(page, () =>
    page.getByRole('button', { name: 'Continue' }).click()
  );
  await page.getByLabel('Password').fill('not the password');
  const error = await nextPage(page, () =>
    page.getByRole('button', { name: 'Sign in' }).click()
  );
  const wallet = await nextPage(page, () =>
    page.goto(`${origin}/authorize?start=wallet`)
  );
  const aria = await nextPage(page, () => page.goto(`${origin}/ui/aria`));
  const notFound = await nextPage(page, () =>
    page.goto(`${origin}/ui/nothing-here`)
  );
  return Object.fromEntries(
    Object.entries({ identifier, password, error, wallet, aria, notFound }).map(
      ([name, html]) => [name, listInlineCode(html)]
    )
  );
}

test('static: no page carries an inline script or a script that is not a file', async ({
  page,
}, testInfo) => {
  const pages = await pagesOf(page, 'static');
  await record(testInfo, 'pages', pages);
  for (const [name, code] of Object.entries(pages)) {
    expect(code.scripts, name).toEqual([]);
    for (const file of code.scriptFiles)
      expect(file, name).toMatch(/^\/ui\/assets\//);
  }
  // The only inline styles are React Aria's two, on its page: the checkbox's
  // input and the select's hidden container (aria.e2e.ts).
  for (const [name, code] of Object.entries(pages)) {
    if (name !== 'aria') expect(code.styles, name).toEqual([]);
  }
  expect(pages['aria']?.styles.map((s) => s.kind)).toEqual([
    'style-attribute',
    'style-attribute',
  ]);
});

test("hydrate: Start's two inline scripts, on every page", async ({
  page,
}, testInfo) => {
  const pages = await pagesOf(page, 'hydrate');
  await record(testInfo, 'pages', pages);
  for (const [name, code] of Object.entries(pages)) {
    expect(
      code.scripts.map((s) => s.kind),
      name
    ).toEqual(['inline-script', 'inline-script']);
    // 1: the router's dehydrated state and the `$_TSR` runtime (seroval).
    expect(code.scripts[0]?.snippet, name).toMatch(
      /^\(self\.\$R=self\.\$R\|\|\{\}\)\["tsr"\]/
    );
    // 2: the stream boundary, which removes itself.
    expect(code.scripts[1]?.snippet, name).toBe(
      'document.currentScript.remove();/*$tsr-stream-boundary*/'
    );
    expect(
      code.scriptFiles.some((file) =>
        /\/ui\/assets\/index-[\w-]+\.js$/.test(file)
      ),
      name
    ).toBe(true);
  }
});

test("transform: Start's handler writes the state script without `<Scripts />`", async ({
  request,
}, testInfo) => {
  // The app that renders no `<Scripts />` but answers through Start's own
  // handler; straight to it, as the proxy does not change the HTML.
  const url = `http://127.0.0.1:${PORTS.transformApp}/ui/aria`;
  let html = '';
  await expect(async () => {
    const response = await request.get(url);
    expect(response.status()).toBe(200);
    html = await response.text();
  }).toPass({ timeout: 10_000 });
  const code = listInlineCode(html);
  await record(testInfo, 'page', code);
  expect(code.scriptFiles).toEqual([]);
  expect(code.scripts.length).toBeGreaterThan(0);
  expect(code.scripts[0]?.snippet).toMatch(
    /^\(self\.\$R=self\.\$R\|\|\{\}\)\["tsr"\]/
  );
});
