import { setTimeout as delay } from 'node:timers/promises';

import { type Browser, chromium, type Locator, type Page } from 'playwright';

/** What a page of the realm asks the person for. */
export type Asked = 'passkey' | 'recovery codes' | 'consent';

/** The control that answers each. */
const CONTROLS: Readonly<Record<Asked, string>> = {
  passkey: 'form[data-passkey] [data-passkey-start]:enabled',
  'recovery codes': 'form input[name="acknowledged"]',
  consent: 'form button[name="decision"][value="allow"]',
};

/** The most pages one sign-in may show. */
const MAX_PAGES = 6;

/** How long a page may take to show what it asks. */
const PAGE_TIMEOUT_MS = 60_000;

/**
 * A person at a browser: headless Chromium, with its virtual authenticator as
 * the device that holds the passkeys. The pages, their scripts, the cookies
 * and the ceremony are the browser's own; the person only presses buttons.
 */
export class Person {
  private readonly browser: Browser;
  readonly page: Page;

  private constructor(browser: Browser, page: Page) {
    this.browser = browser;
    this.page = page;
  }

  static async open(): Promise<Person> {
    const browser = await chromium.launch();
    const context = await browser.newContext({
      locale: 'en-US',
      timezoneId: 'UTC',
    });
    // The person presses the page's button. A page that offers passkeys by
    // autofill asks for one as it loads, and the virtual authenticator, always
    // present, would answer that before the button is pressed, or while it is.
    await context.addInitScript(() => {
      if (!('PublicKeyCredential' in window)) return;
      PublicKeyCredential.isConditionalMediationAvailable = () =>
        Promise.resolve(false);
    });
    const page = await context.newPage();
    // The authenticator belongs to this page, so the person stays on it.
    const devtools = await context.newCDPSession(page);
    await devtools.send('WebAuthn.enable');
    await devtools.send('WebAuthn.addVirtualAuthenticator', {
      options: {
        protocol: 'ctap2',
        transport: 'internal',
        hasResidentKey: true,
        hasUserVerification: true,
        isUserVerified: true,
        automaticPresenceSimulation: true,
      },
    });
    return new Person(browser, page);
  }

  close(): Promise<void> {
    return this.browser.close();
  }

  /** Open an enrolment link, continue, and create the passkey. */
  async enrol(link: string): Promise<Asked[]> {
    await this.page.goto(link);
    await this.press(
      this.page.locator('form[action="/auth/admin-enrolment"] [type="submit"]')
    );
    return this.answer(
      ({ searchParams }) =>
        searchParams.get('result') === 'enrolled' ||
        searchParams.get('enrolled') === 'true'
    );
  }

  /** Open a console, sign in, and return what the realm asked on the way to its start page. */
  async signIn(origin: string): Promise<Asked[]> {
    await this.page.goto(origin);
    await this.press(
      this.page.locator('form[action="/auth/login"] [type="submit"]')
    );
    return this.answer((url) => url.origin === origin && url.pathname === '/');
  }

  /** The text of the page's main part. */
  text(): Promise<string> {
    return this.page.locator('main').innerText();
  }

  /** Press a control that leaves the page. The mark goes with the document it is on. */
  private async press(control: Locator): Promise<void> {
    await control.waitFor({ state: 'visible', timeout: PAGE_TIMEOUT_MS });
    await this.page.evaluate(() => {
      Object.assign(window, { answered: true });
    });
    await control.click();
  }

  /** Answer each page of the realm until the browser arrives. */
  private async answer(arrived: (url: URL) => boolean): Promise<Asked[]> {
    const asked: Asked[] = [];
    for (;;) {
      const next = await this.next(arrived, asked);
      if (next === 'arrived') return asked;
      asked.push(next);
      if (asked.length > MAX_PAGES) {
        throw new Error(
          `the realm keeps asking (${asked.join(', ')}): ${await this.where()}`
        );
      }
      const control = this.page
        .locator(CONTROLS[next])
        .filter({ visible: true })
        .first();
      if (next === 'recovery codes') {
        await control.check();
        await this.press(
          control.locator('xpath=ancestor::form').locator('[type="submit"]')
        );
      } else {
        await this.press(control);
      }
    }
  }

  /** What the next page asks, once the browser has left the one just answered. */
  private async next(
    arrived: (url: URL) => boolean,
    asked: readonly Asked[]
  ): Promise<Asked | 'arrived'> {
    const deadline = Date.now() + PAGE_TIMEOUT_MS;
    while (Date.now() < deadline) {
      try {
        const loaded = await this.page.evaluate(
          () => document.readyState === 'complete' && !('answered' in window)
        );
        if (loaded) {
          const url = new URL(this.page.url());
          if (arrived(url)) return 'arrived';
          // Where a console sends a sign-in that failed.
          if (url.pathname === '/signed-out') break;
          for (const [name, control] of Object.entries(CONTROLS)) {
            const shown = this.page.locator(control).filter({ visible: true });
            if ((await shown.count()) > 0) return name as Asked;
          }
        }
      } catch (error) {
        // The page was replaced under the question: ask the next one.
        if (!/context was destroyed|navigat/i.test(String(error))) throw error;
      }
      await delay(100);
    }
    throw new Error(
      `the browser did not arrive after ${asked.join(', ') || 'no page'}: ${await this.where()}`
    );
  }

  /** Where the browser is, for a failure's message. */
  private async where(): Promise<string> {
    const text = await this.page.locator('body').innerText();
    return `${this.page.url()} shows:\n${text.slice(0, 1500)}`;
  }
}
