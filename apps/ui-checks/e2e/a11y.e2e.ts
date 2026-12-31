import { expect, type Locator, type Page, test } from '@playwright/test';

import { checkPage, runAxe } from '../src/axe.js';
import { HOSTED_HCAPTCHA, standInProviders } from '../src/hosted-challenge.js';
import { COLOR_SCHEMES, settle } from '../src/page.js';
import { inLocaleOf, TARGETS } from './targets.js';

// WCAG 2.2 A and AA rules of axe-core on every registered page and state, in light and dark.
for (const target of TARGETS) {
  inLocaleOf(target, () => {
    test(`${target.id} (${target.path})`, async ({ page }) => {
      await checkPage(page, target.url, { id: target.id });
    });
  });
}

// #619: the sign-in page's two answer alerts, which its script shows (JavaScript on), so no URL
// opens them: a throttled answer and an unavailable service, each scanned once shown, in light
// and dark. The stub Interaction API answers these two addresses so.
const START = TARGETS.find((target) => target.id === 'ceremony-app/start');
for (const [address, status] of [
  ['throttled@example.com', '429'],
  ['unavailable@example.com', '503'],
] as const) {
  test(`ceremony-app/start, its ${status} alert`, async ({ page }) => {
    test.skip(
      START === undefined,
      'the ceremony app is not among the apps checked'
    );
    const start = START as NonNullable<typeof START>;
    await checkPage(page, start.url, {
      id: start.id,
      prepare: async (shown) => {
        await shown.getByLabel('Email address').fill(address);
        await shown.getByRole('button', { name: 'Continue' }).click();
        await expect(
          shown.locator(`[data-answer-alert="${status}"]`)
        ).toBeVisible();
      },
    });
  });
}

// #650: "use a recovery code" shows the same throttled alert, which its script shows when the
// answer is throttled. The stub Interaction API answers this code with a `429`.
const RECOVERY_CODE = TARGETS.find(
  (target) => target.id === 'ceremony-app/recovery-code'
);
test('ceremony-app/recovery-code, its 429 alert', async ({ page }) => {
  test.skip(
    RECOVERY_CODE === undefined,
    'the ceremony app is not among the apps checked'
  );
  const target = RECOVERY_CODE as NonNullable<typeof RECOVERY_CODE>;
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (shown) => {
      await shown.getByLabel('Recovery code').fill('tttt-tttt-tttt-tttt');
      await shown.getByRole('button', { name: 'Use this code' }).click();
      await expect(shown.locator('[data-answer-alert="429"]')).toBeVisible();
    },
  });
});

// #654: the TOTP code's and the set-up's throttled alerts, which the sign-in script shows when the
// answer is throttled. The stub Interaction API answers this code with a `429`. The set-up's key as
// text, which the script shows too, is in every scan of its page.
for (const id of ['ceremony-app/totp', 'ceremony-app/totp-setup']) {
  const target = TARGETS.find((candidate) => candidate.id === id);
  test(`${id}, its 429 alert`, async ({ page }) => {
    test.skip(
      target === undefined,
      'the ceremony app is not among the apps checked'
    );
    const totp = target as NonNullable<typeof target>;
    await checkPage(page, totp.url, {
      id: totp.id,
      prepare: async (shown) => {
        await shown.getByLabel('Code', { exact: true }).fill('000000');
        await shown.getByRole('button', { name: 'Verify' }).click();
        await expect(
          shown.locator('form:has([name="otp"]) [data-answer-alert="429"]')
        ).toBeVisible();
      },
    });
  });
}

// #652: the passkey control's states, which its script shows (JavaScript on), so no URL opens
// them: waiting for the device, cancelled, timed out and failed, each scanned once shown on a
// passkey-bound account's page and on the passkey offered after a sign-in, in light and dark;
// and the note a browser without WebAuthn shows. The browser's WebAuthn calls are stubbed to
// end each way, as no device answers here.
const PASSKEY_ACCOUNT = TARGETS.find(
  (target) => target.id === 'ceremony-app/passkey/account'
);
const PASSKEY_ENROL = TARGETS.find(
  (target) => target.id === 'ceremony-app/passkey-enrol'
);
// #622: the approval's passkey and the admin enrolment's, on their own pages.
const APPROVAL = TARGETS.find(
  (target) => target.id === 'ceremony-app/approval'
);
const ENROLMENT_STEP = TARGETS.find(
  (target) => target.id === 'ceremony-app/admin-enrolment-step'
);
const PASSKEY_ENDINGS = [
  ['waiting', ''],
  ['cancelled', 'NotAllowedError'],
  ['timeout', 'TimeoutError'],
  ['failed', 'InvalidStateError'],
] as const;
// Titled by the page's id, not the target's: with the ceremony app not checked both are absent,
// and two tests may not share a title.
for (const [id, target, button] of [
  ['ceremony-app/passkey/account', PASSKEY_ACCOUNT, 'Use a passkey'],
  ['ceremony-app/passkey-enrol', PASSKEY_ENROL, 'Add a passkey'],
  ['ceremony-app/approval', APPROVAL, 'Approve with a passkey'],
  ['ceremony-app/admin-enrolment-step', ENROLMENT_STEP, 'Register a passkey'],
] as const) {
  for (const [state, error] of PASSKEY_ENDINGS) {
    test(`${id}, its ${state} state`, async ({ page }) => {
      test.skip(
        target === undefined,
        'the ceremony app is not among the apps checked'
      );
      const shown = target as NonNullable<typeof target>;
      // An empty name is a request that never ends: the person has not answered the device yet.
      await page.addInitScript((name) => {
        const end = () =>
          name === ''
            ? new Promise<null>(() => undefined)
            : Promise.reject(new DOMException('The ceremony ended.', name));
        navigator.credentials.get = end;
        navigator.credentials.create = end;
      }, error);
      await checkPage(page, shown.url, {
        id: shown.id,
        prepare: async (loaded) => {
          await loaded.getByRole('button', { name: button }).click();
          await expect(
            loaded.locator(`[data-passkey-state="${state}"]`)
          ).toBeVisible();
        },
      });
    });
  }
}

test('ceremony-app/passkey/account, its note where the browser has no WebAuthn', async ({
  page,
}) => {
  test.skip(
    PASSKEY_ACCOUNT === undefined,
    'the ceremony app is not among the apps checked'
  );
  const target = PASSKEY_ACCOUNT as NonNullable<typeof PASSKEY_ACCOUNT>;
  await page.addInitScript(() => {
    Reflect.deleteProperty(window, 'PublicKeyCredential');
  });
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (loaded) => {
      await expect(
        loaded.getByText('Passkeys are not available here')
      ).toBeVisible();
      await expect(
        loaded.getByRole('button', { name: 'Use a passkey' })
      ).toBeHidden();
    },
  });
});

// #1021: a hosted bot challenge, its provider's widget in the challenge host's frame, scanned
// with the frame once the widget shows (src/hosted-challenge.ts).
const CHALLENGE = TARGETS.find(
  (target) => target.id === 'ceremony-app/challenge'
);
test('ceremony-app/challenge, a hosted provider in its frame', async ({
  page,
}) => {
  test.skip(
    CHALLENGE === undefined,
    'the ceremony app is not among the apps checked'
  );
  const challenge = CHALLENGE as NonNullable<typeof CHALLENGE>;
  await standInProviders(page);
  await checkPage(page, `${new URL(challenge.url).origin}${HOSTED_HCAPTCHA}`, {
    id: challenge.id,
    prepare: async (shown) => {
      await expect(
        shown
          .frameLocator('iframe[data-challenge-frame]')
          .getByRole('button', { name: 'I am human' })
      ).toBeVisible();
    },
  });
});

// #622: the approval page's alert for an operation its script could not show, which only a failed
// personal read opens.
test('ceremony-app/approval, its alert when the operation cannot be shown', async ({
  page,
}) => {
  test.skip(
    APPROVAL === undefined,
    'the ceremony app is not among the apps checked'
  );
  const target = APPROVAL as NonNullable<typeof APPROVAL>;
  await page.route('**/personal', (route) =>
    route.fulfill({ status: 410, body: '' })
  );
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (loaded) => {
      await expect(
        loaded.getByText('The change could not be shown')
      ).toBeVisible();
    },
  });
});

// #658: the account chooser while its script waits for the list, which no URL opens: the read is
// held back, so the page never comes to rest and is scanned as it stands.
const CHOOSER = TARGETS.find(
  (target) => target.id === 'ceremony-app/select-account'
);
test('ceremony-app/select-account, while its accounts are loading', async ({
  page,
}) => {
  test.skip(
    CHOOSER === undefined,
    'the ceremony app is not among the apps checked'
  );
  const target = CHOOSER as NonNullable<typeof CHOOSER>;
  await page.route('**/personal', () => undefined);
  for (const colorScheme of COLOR_SCHEMES) {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
    await page.goto(target.url);
    await expect(page.getByRole('status')).toHaveText('Loading your accounts…');
    await settle(page);
    expect((await runAxe(page)).violations, colorScheme).toEqual([]);
  }
});

// #661: the device confirmation while its script reads where the request came from, with "Continue"
// held back, which no URL opens either.
const DEVICE_CONFIRM = TARGETS.find(
  (target) => target.id === 'ceremony-app/device-confirm'
);
test('ceremony-app/device-confirm, while where the request came from is loading', async ({
  page,
}) => {
  test.skip(
    DEVICE_CONFIRM === undefined,
    'the ceremony app is not among the apps checked'
  );
  const target = DEVICE_CONFIRM as NonNullable<typeof DEVICE_CONFIRM>;
  await page.route('**/personal', () => undefined);
  for (const colorScheme of COLOR_SCHEMES) {
    await page.emulateMedia({ colorScheme, reducedMotion: 'reduce' });
    await page.goto(target.url);
    await expect(
      page.getByRole('status').filter({ hasText: 'Loading' })
    ).toBeVisible();
    await expect(page.getByRole('button', { name: 'Continue' })).toBeDisabled();
    await settle(page);
    expect((await runAxe(page)).violations, colorScheme).toEqual([]);
  }
});

// #625: the developer portal's confirmations on a client's page, which a press opens: ending one
// session, revoking one refresh token, and revoking all of the client's access with its client ID
// typed, each scanned once shown, in light and dark.
const CLIENT_PAGE = TARGETS.find(
  (target) => target.id === 'developer-portal/client'
);
for (const [name, opener, typed] of [
  ['end-session', 'End the session of Ada Lovelace', undefined],
  ['revoke-token', 'Revoke the refresh token of Ada Lovelace', undefined],
  ['revoke-all', 'Revoke all access…', 'demo-app-3f9a1c'],
] as const) {
  test(`developer-portal/client, its ${name} confirmation`, async ({
    page,
  }) => {
    test.skip(
      CLIENT_PAGE === undefined,
      'the developer portal is not among the apps checked'
    );
    const target = CLIENT_PAGE as NonNullable<typeof CLIENT_PAGE>;
    await checkPage(page, target.url, {
      id: target.id,
      prepare: async (shown) => {
        await shown.getByRole('button', { name: opener, exact: true }).click();
        const dialog = shown.getByRole('alertdialog');
        await expect(dialog).toBeVisible();
        if (typed !== undefined) {
          await dialog.getByLabel(/Type the client ID/).fill(typed);
          await expect(
            dialog.getByRole('button', { name: 'Revoke all access' })
          ).toBeEnabled();
        }
      },
    });
  });
}

// #715: the flow test console's whole run, which presses reach: the authorization request built,
// the realm's answer back with its checks, the code exchanged and the tokens decoded in the
// browser, labelled as test tokens, scanned once shown, in light and dark. The run is the
// development public client's against the fake realm, in a developer session of its own (the
// front's `ui_checks_session=flow-test`), so no other check sees it.
const FLOW_TEST = TARGETS.find(
  (target) => target.id === 'developer-portal/flow-test'
);
test('developer-portal/flow-test, a whole run to its decoded tokens', async ({
  page,
}) => {
  test.skip(
    FLOW_TEST === undefined,
    'the developer portal is not among the apps checked'
  );
  const target = FLOW_TEST as NonNullable<typeof FLOW_TEST>;
  const ready = new URL('/flow-test?client=flowtest', target.url).href;
  await page
    .context()
    .addCookies([
      { name: 'ui_checks_session', value: 'flow-test', url: target.url },
    ]);
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (loaded) => {
      // Each scheme runs a flow of its own; the first one's run is still in the session.
      await loaded.goto(ready, { waitUntil: 'load' });
      await loaded.waitForLoadState('networkidle');
      await settle(loaded);
      const over = loaded.getByRole('button', { name: 'Start over' });
      if (await over.isVisible()) {
        await over.click();
        await expect(
          loaded.getByRole('heading', { name: '1. Pick a client' })
        ).toBeVisible();
      }
      await loaded
        .getByRole('button', { name: 'Build the authorization request' })
        .click();
      // To the fake realm, which answers at once, and back through the console's callback.
      await loaded.getByRole('link', { name: 'Go to the realm' }).click();
      await loaded.waitForURL(new URL('/flow-test', target.url).href);
      await loaded.waitForLoadState('networkidle');
      await settle(loaded);
      await loaded.getByRole('button', { name: 'Exchange the code' }).click();
      await expect(
        loaded.getByRole('region', { name: 'Test token: access token' })
      ).toBeVisible();
      await expect(
        loaded.getByRole('region', { name: 'Test token: ID token' })
      ).toBeVisible();
      await expect(
        loaded.getByText('"client_id": "flowtest-3f9a1c"').first()
      ).toBeVisible();
    },
  });
});

// #684: the account console's dark mode switch. The pages follow the system (the scans above), and
// the person can pick the other mode by hand: pressed, the page turns to it, keeps it across a
// reload, and is scanned so, in light and dark.
const ACCOUNT_OVERVIEW = TARGETS.find(
  (target) => target.id === 'account-console/overview'
);
test('account-console/overview, switched by hand to the other mode', async ({
  page,
}) => {
  test.skip(
    ACCOUNT_OVERVIEW === undefined,
    'the account console is not among the apps checked'
  );
  const target = ACCOUNT_OVERVIEW as NonNullable<typeof ACCOUNT_OVERVIEW>;
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (loaded) => {
      // Each scheme starts from no choice: the light run's would carry into the dark one.
      await loaded.evaluate(() => localStorage.clear());
      await loaded.reload();
      const toggle = loaded.getByRole('button', { name: 'Dark mode' });
      const systemDark = await loaded.evaluate(
        () => matchMedia('(prefers-color-scheme: dark)').matches
      );
      await expect(toggle).toHaveAttribute('aria-pressed', String(systemDark));
      await toggle.click();
      const chosen = systemDark ? 'light' : 'dark';
      await expect(loaded.locator('html')).toHaveAttribute(
        'data-theme',
        chosen
      );
      await expect(toggle).toHaveAttribute('aria-pressed', String(!systemDark));
      await loaded.reload();
      await expect(loaded.locator('html')).toHaveAttribute(
        'data-theme',
        chosen
      );
      await expect(
        loaded.getByRole('button', { name: 'Dark mode' })
      ).toHaveAttribute('aria-pressed', String(!systemDark));
    },
  });
});

// #688: the account console's sessions page, its "Sign out everywhere" confirmation, which a press
// opens, in light and dark: as it opens, and with "Stay signed in on this browser" on. Nothing is
// confirmed: it would end the one session every check of the console shares.
const ACCOUNT_SESSIONS = TARGETS.find(
  (target) => target.id === 'account-console/sessions'
);
for (const keep of [false, true]) {
  test(`account-console/sessions, the sign out everywhere dialog${keep ? ', keeping this browser' : ''}`, async ({
    page,
  }) => {
    test.skip(
      ACCOUNT_SESSIONS === undefined,
      'the account console is not among the apps checked'
    );
    const sessions = ACCOUNT_SESSIONS as NonNullable<typeof ACCOUNT_SESSIONS>;
    await checkPage(page, sessions.url, {
      id: sessions.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('button', { name: 'Sign out everywhere…' })
          .click();
        const dialog = loaded.getByRole('alertdialog', {
          name: 'Sign out everywhere?',
        });
        await expect(dialog).toBeVisible();
        if (keep) {
          await dialog
            .getByRole('checkbox', { name: 'Stay signed in on this browser' })
            .check();
          await expect(
            dialog.getByRole('button', { name: 'Sign out everywhere else' })
          ).toBeVisible();
        }
      },
    });
  });
}

// #689: the account console's security log, the "This wasn't me" confirmation, which a press
// opens, in light and dark. Nothing is reported: a report would end a session of the one person
// every check of the console shares.
const ACCOUNT_SECURITY_LOG = TARGETS.find(
  (target) => target.id === 'account-console/security-log'
);
test('account-console/security-log, the this wasn’t me dialog', async ({
  page,
}) => {
  test.skip(
    ACCOUNT_SECURITY_LOG === undefined,
    'the account console is not among the apps checked'
  );
  const log = ACCOUNT_SECURITY_LOG as NonNullable<typeof ACCOUNT_SECURITY_LOG>;
  await checkPage(page, log.url, {
    id: log.id,
    prepare: async (loaded) => {
      await loaded
        .getByRole('button', { name: "This wasn't me" })
        .first()
        .click();
      await expect(
        loaded.getByRole('alertdialog', { name: 'Report this sign-in?' })
      ).toBeVisible();
    },
  });
});

// #691: the account console's connected apps, the "Remove access" confirmation of each kind of app,
// which a press opens, in light and dark. Nothing is removed: every check of the console shares the
// one person's apps.
const ACCOUNT_APPS = TARGETS.find(
  (target) => target.id === 'account-console/connected-apps'
);
for (const [name, app] of [
  ['a verified app', 'notes.example.com'],
  ['an unverified app', 'Unverified app'],
  ['an app on a shared hosting address', 'quick-tasks.pages.example'],
] as const) {
  test(`account-console/connected-apps, the remove access dialog of ${name}`, async ({
    page,
  }) => {
    test.skip(
      ACCOUNT_APPS === undefined,
      'the account console is not among the apps checked'
    );
    const apps = ACCOUNT_APPS as NonNullable<typeof ACCOUNT_APPS>;
    await checkPage(page, apps.url, {
      id: apps.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('listitem')
          .filter({ has: loaded.getByRole('heading', { name: app }) })
          .getByRole('button', { name: 'Remove access' })
          .click();
        const dialog = loaded.getByRole('alertdialog', {
          name: "Remove this app's access?",
        });
        await expect(dialog).toContainText(app);
      },
    });
  });
}

// #692: the account console's account deletion, in light and dark: the word that is not the one
// asked for, said under the field, and the dialog that asks once more, each after a press. Nothing
// is deleted: every check of the console shares the one person's account.
const ACCOUNT_DELETION = TARGETS.find(
  (target) => target.id === 'account-console/security-delete-account'
);
for (const [name, typed] of [
  ['another word typed', 'yes'],
  ['the delete account dialog', 'delete'],
] as const) {
  test(`account-console/security-delete-account, ${name}`, async ({ page }) => {
    test.skip(
      ACCOUNT_DELETION === undefined,
      'the account console is not among the apps checked'
    );
    const deletion = ACCOUNT_DELETION as NonNullable<typeof ACCOUNT_DELETION>;
    await checkPage(page, deletion.url, {
      id: deletion.id,
      prepare: async (loaded) => {
        const field = loaded.getByLabel('Type “delete” to confirm');
        await field.fill(typed);
        await loaded.getByRole('button', { name: 'Delete account…' }).click();
        if (typed === 'delete') {
          await expect(
            loaded.getByRole('alertdialog', {
              name: 'Delete your account for good?',
            })
          ).toBeVisible();
        } else {
          await expect(field).toHaveAccessibleDescription(
            /That is not the word/
          );
        }
      },
    });
  });
}

// #686: the account console's passkeys page, its two dialogs, which a press opens, in light and
// dark: the rename, with the passkey's name in its field and then with a name it cannot take, and
// the removal's confirmation. Nothing is sent: the passkeys are the checks' preview, not the
// person's (`?state=with-passkeys`).
const ACCOUNT_PASSKEYS = TARGETS.find(
  (target) => target.id === 'account-console/security-passkeys/with-passkeys'
);
for (const [name, opener, dialogRole, dialogName, invalid] of [
  ['the rename dialog', 'Rename', 'dialog', 'Rename passkey', false],
  [
    'the rename dialog, with a name it cannot take',
    'Rename',
    'dialog',
    'Rename passkey',
    true,
  ],
  [
    'the remove dialog',
    'Remove',
    'alertdialog',
    'Remove Blue security key?',
    false,
  ],
] as const) {
  test(`account-console/security-passkeys, ${name}`, async ({ page }) => {
    test.skip(
      ACCOUNT_PASSKEYS === undefined,
      'the account console is not among the apps checked'
    );
    const passkeys = ACCOUNT_PASSKEYS as NonNullable<typeof ACCOUNT_PASSKEYS>;
    await checkPage(page, passkeys.url, {
      id: passkeys.id,
      prepare: async (loaded) => {
        const entry = loaded.getByRole('listitem').filter({
          has: loaded.getByRole('heading', { name: 'Blue security key' }),
        });
        await entry.getByRole('button', { name: opener }).click();
        const dialog = loaded.getByRole(dialogRole, { name: dialogName });
        await expect(dialog).toBeVisible();
        if (invalid) {
          await dialog.getByLabel('Name').fill('<b>key</b>');
          await dialog.getByRole('button', { name: 'Save name' }).click();
          await expect(dialog.getByLabel('Name')).toHaveAttribute(
            'aria-invalid',
            'true'
          );
        }
      },
    });
  });
}

// #1507: the account console's linked sign-ins page, the alert dialog that asks before an account
// or a wallet is removed, in light and dark. Nothing is sent: the links are the checks' preview
// (`?state=linked`).
const LINKED_SIGN_INS = TARGETS.find(
  (target) => target.id === 'account-console/security-linked-sign-ins/linked'
);
for (const name of ['Example Work', 'Wallet']) {
  test(`account-console/security-linked-sign-ins, the remove dialog of ${name}`, async ({
    page,
  }) => {
    test.skip(
      LINKED_SIGN_INS === undefined,
      'the account console is not among the apps checked'
    );
    const shown = LINKED_SIGN_INS as NonNullable<typeof LINKED_SIGN_INS>;
    await checkPage(page, shown.url, {
      id: shown.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('listitem')
          .filter({ has: loaded.getByRole('heading', { name }) })
          .getByRole('button', { name: 'Remove' })
          .click();
        await expect(
          loaded.getByRole('alertdialog', { name: `Remove ${name}?` })
        ).toBeVisible();
      },
    });
  });
}

// #687: the account console's authenticator app and recovery codes pages, the alert dialog each
// press opens, in light and dark: the removal of the app (`?state=on`) and a new set of codes
// (`?state=with-codes`). Nothing is sent: the account is the checks' preview, not the person's.
for (const [id, opener, dialogName] of [
  [
    'account-console/security-authenticator-app/on',
    'Remove',
    'Remove the authenticator app?',
  ],
  [
    'account-console/security-recovery-codes/with-codes',
    'Make new codes',
    'Make a new set of recovery codes?',
  ],
] as const) {
  const target = TARGETS.find((candidate) => candidate.id === id);
  test(`${id.split('/').slice(0, 2).join('/')}, the ${opener.toLowerCase()} dialog`, async ({
    page,
  }) => {
    test.skip(
      target === undefined,
      'the account console is not among the apps checked'
    );
    const shown = target as NonNullable<typeof target>;
    await checkPage(page, shown.url, {
      id: shown.id,
      prepare: async (loaded) => {
        await loaded.getByRole('button', { name: opener, exact: true }).click();
        await expect(
          loaded.getByRole('alertdialog', { name: dialogName })
        ).toBeVisible();
      },
    });
  });
}

// #690: the account console's address page, the answers its script says under a field, which no
// URL opens: an address that is none on the form (`/profile/address`), and a code that is not eight
// digits on the code step (`?state=code`), each after a press, in light and dark. Nothing is sent:
// the page checks both before it posts.
for (const [id, label, typed, button, error] of [
  [
    'account-console/profile-address',
    'New email address',
    'not an address',
    'Send code',
    'Enter an email address, such as name@example.com.',
  ],
  [
    'account-console/profile-address/code',
    'Code from the email',
    '1234',
    'Confirm',
    'Enter the 8 digits from the email, with nothing else.',
  ],
] as const) {
  const target = TARGETS.find((candidate) => candidate.id === id);
  test(`${id}, a refused ${label.toLowerCase()}`, async ({ page }) => {
    test.skip(
      target === undefined,
      'the account console is not among the apps checked'
    );
    const shown = target as NonNullable<typeof target>;
    await checkPage(page, shown.url, {
      id: shown.id,
      prepare: async (loaded) => {
        await loaded.getByLabel(label).fill(typed);
        await loaded.getByRole('button', { name: button, exact: true }).click();
        await expect(loaded.getByLabel(label)).toHaveAccessibleDescription(
          new RegExp(error)
        );
      },
    });
  });
}

// #679: the admin console's administration screens, each form and review that a press opens: the
// form of a new admin, its diff and the step-up dialog over it; the role editor's permission
// picker; and the forms of a new service account and a new workload issuer. Nothing is saved:
// the dialog is scanned before Continue, so the fake realm is left as it was.
const CONSOLE_ADMINS = TARGETS.find(
  (target) => target.id === 'admin-console/admins'
);
const CONSOLE_ROLES = TARGETS.find(
  (target) => target.id === 'admin-console/admin-roles'
);
const CONSOLE_SERVICE_ACCOUNTS = TARGETS.find(
  (target) => target.id === 'admin-console/service-accounts'
);
for (const [name, target, opener, shown] of [
  [
    'the new admin form',
    CONSOLE_ADMINS,
    'Add an admin',
    'Link valid for (minutes)',
  ],
  ['the permission picker', CONSOLE_ROLES, 'Create a role', 'Name'],
  [
    'the new service account form',
    CONSOLE_SERVICE_ACCOUNTS,
    'Create a service account',
    'Client ID',
  ],
  [
    'the new workload issuer form',
    CONSOLE_SERVICE_ACCOUNTS,
    'Add a workload issuer',
    'Audience',
  ],
] as const) {
  test(`admin-console, ${name}`, async ({ page }) => {
    test.skip(
      target === undefined,
      'the admin console is not among the apps checked'
    );
    const opened = target as NonNullable<typeof target>;
    await checkPage(page, opened.url, {
      id: opened.id,
      prepare: async (loaded) => {
        await loaded.getByRole('button', { name: opener, exact: true }).click();
        await expect(loaded.getByLabel(shown, { exact: true })).toBeVisible();
      },
    });
  });
}

// #680: the approvals inbox and the two-admin rule, each part a press opens: a request's details,
// with its rendered operation and the requester's note; the diff of withdrawing the admin's own
// request; and the diff of a change of the mandatory set, which the admin API previews. Nothing is
// saved, so the fake realm is left as it was.
const CONSOLE_APPROVALS = TARGETS.find(
  (target) => target.id === 'admin-console/approvals'
);
const CONSOLE_WAITING = TARGETS.find(
  (target) => target.id === 'admin-console/approvals/waiting'
);
const CONSOLE_TWO_ADMIN = TARGETS.find(
  (target) => target.id === 'admin-console/two-admin'
);

test('admin-console, a waiting request’s details', async ({ page }) => {
  test.skip(
    CONSOLE_WAITING === undefined,
    'the admin console is not among the apps checked'
  );
  const target = CONSOLE_WAITING as NonNullable<typeof CONSOLE_WAITING>;
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (loaded) => {
      // Another admin's passkey removal, whose details name the account and the passkey.
      await loaded
        .locator('[data-approval="e6000000-0000-4000-8000-000000000001"]')
        .getByText('Details', { exact: true })
        .click();
      await expect(
        loaded.getByRole('table', { name: 'What the request does' }).first()
      ).toBeVisible();
    },
  });
});

test('admin-console, the diff of withdrawing a request', async ({ page }) => {
  test.skip(
    CONSOLE_APPROVALS === undefined,
    'the admin console is not among the apps checked'
  );
  const target = CONSOLE_APPROVALS as NonNullable<typeof CONSOLE_APPROVALS>;
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (loaded) => {
      await loaded
        .getByRole('button', { name: /^Withdraw the request/ })
        .first()
        .click();
      await expect(
        loaded.getByRole('table', { name: 'The changes this save makes' })
      ).toBeVisible();
    },
  });
});

test('admin-console, the diff of a two-admin rule change', async ({ page }) => {
  test.skip(
    CONSOLE_TWO_ADMIN === undefined,
    'the admin console is not among the apps checked'
  );
  const target = CONSOLE_TWO_ADMIN as NonNullable<typeof CONSOLE_TWO_ADMIN>;
  await checkPage(page, target.url, {
    id: target.id,
    prepare: async (loaded) => {
      await loaded.getByRole('checkbox', { name: 'realms.delete' }).check();
      await expect(loaded.locator('[data-needs="one"]')).toBeVisible();
      await loaded.getByRole('button', { name: 'Review the change' }).click();
      await expect(
        loaded.getByRole('table', { name: 'The changes this save makes' })
      ).toBeVisible();
    },
  });
});

test('admin-console, a new admin’s diff and the step-up dialog over it', async ({
  page,
}) => {
  test.skip(
    CONSOLE_ADMINS === undefined,
    'the admin console is not among the apps checked'
  );
  const target = CONSOLE_ADMINS as NonNullable<typeof CONSOLE_ADMINS>;
  for (const step of ['diff', 'dialog'] as const) {
    await checkPage(page, target.url, {
      id: target.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('button', { name: 'Add an admin', exact: true })
          .click();
        await loaded.getByRole('button', { name: 'Review the change' }).click();
        await expect(
          loaded.getByRole('table', { name: 'The changes this save makes' })
        ).toBeVisible();
        if (step === 'dialog') {
          await loaded.getByRole('button', { name: 'Save changes' }).click();
          await expect(
            loaded.getByRole('dialog', { name: 'Approve this change' })
          ).toBeVisible();
        }
      },
    });
  }
});

// #681: the users screens, each form, review and dialog a press opens: the invitation form and
// its diff; on an account's page, the diff of a profile change, the diff of disabling the account,
// the typed confirmation of its deletion, and the deletion's diff with the step-up dialog over it.
// Nothing is saved, so the fake realm is left as it was.
const CONSOLE_USERS = TARGETS.find(
  (target) => target.id === 'admin-console/users'
);
const CONSOLE_USER = TARGETS.find(
  (target) => target.id === 'admin-console/user'
);

test('admin-console, the invitation form and its diff', async ({ page }) => {
  test.skip(
    CONSOLE_USERS === undefined,
    'the admin console is not among the apps checked'
  );
  const target = CONSOLE_USERS as NonNullable<typeof CONSOLE_USERS>;
  for (const step of ['form', 'diff'] as const) {
    await checkPage(page, target.url, {
      id: target.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('button', { name: 'Invite a user', exact: true })
          .click();
        await loaded.getByLabel('First name', { exact: true }).fill('Dorothy');
        await loaded
          .getByLabel('Contact address (optional)')
          .fill('dorothy@example.com');
        if (step === 'diff') {
          await loaded
            .getByRole('button', { name: 'Review the change' })
            .click();
          await expect(
            loaded.getByRole('table', { name: 'The changes this save makes' })
          ).toBeVisible();
        }
      },
    });
  }
});

test('admin-console, an account’s reviews and its typed confirmation', async ({
  page,
}) => {
  test.skip(
    CONSOLE_USER === undefined,
    'the admin console is not among the apps checked'
  );
  const target = CONSOLE_USER as NonNullable<typeof CONSOLE_USER>;
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const steps: Record<string, (loaded: Page) => Promise<void>> = {
    profile: async (loaded) => {
      await loaded.getByLabel('First name', { exact: true }).fill('Grace B.');
      await loaded.getByRole('button', { name: 'Review the change' }).click();
      await expect(diff(loaded)).toBeVisible();
    },
    disabling: async (loaded) => {
      await loaded.getByRole('switch', { name: 'Enabled' }).click();
      await expect(diff(loaded)).toBeVisible();
    },
    confirmation: async (loaded) => {
      await loaded.getByRole('button', { name: 'Delete the account' }).click();
      await expect(
        loaded.getByRole('alertdialog', { name: 'Delete Grace Hopper?' })
      ).toBeVisible();
    },
    deletion: async (loaded) => {
      await loaded.getByRole('button', { name: 'Delete the account' }).click();
      const dialog = loaded.getByRole('alertdialog', {
        name: 'Delete Grace Hopper?',
      });
      await dialog.getByRole('textbox').fill('Grace Hopper');
      await dialog.getByRole('button', { name: 'Review the deletion' }).click();
      await expect(diff(loaded)).toBeVisible();
      await loaded.getByRole('button', { name: 'Save changes' }).click();
      await expect(
        loaded.getByRole('dialog', { name: 'Approve this change' })
      ).toBeVisible();
    },
  };
  for (const prepare of Object.values(steps)) {
    await checkPage(page, target.url, { id: target.id, prepare });
  }
});

// #682: an account's credentials tab, each confirmation, form and review a press opens: the
// confirmation of a removal, its diff with the step-up dialog over it, the review of a mailed and
// of a copied link, of an address change and of an enterprise subject's link. Nothing is saved:
// the step-up dialog is scanned before Continue, and a write's review before Save, so the fake
// realm is left as it was.
const CONSOLE_CREDENTIALS = TARGETS.find(
  (target) => target.id === 'admin-console/user-credentials'
);
// An invited account's tab, whose link a mailbox can redeem: Annie's holds a passkey and an
// authenticator app, which a mailed reset does not replace, so her tab offers no mailed link.
const CONSOLE_CREDENTIALS_INVITED = TARGETS.find(
  (target) => target.id === 'admin-console/user-credentials/invited'
);

test('admin-console, the credentials tab’s confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_CREDENTIALS === undefined,
    'the admin console is not among the apps checked'
  );
  const target = CONSOLE_CREDENTIALS as NonNullable<typeof CONSOLE_CREDENTIALS>;
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const steps: Record<string, (loaded: Page) => Promise<void>> = {
    confirmation: async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Remove the authenticator app' })
        .click();
      await expect(
        loaded.getByRole('alertdialog', {
          name: 'Remove the authenticator app?',
        })
      ).toBeVisible();
    },
    removal: async (loaded) => {
      await loaded
        .getByRole('button', { name: /^Remove the passkey added/ })
        .click();
      const dialog = loaded.getByRole('alertdialog', {
        name: 'Remove this passkey?',
      });
      await dialog.getByRole('button', { name: 'Remove', exact: true }).click();
      await expect(diff(loaded)).toBeVisible();
      await loaded.getByRole('button', { name: 'Save changes' }).click();
      await expect(
        loaded.getByRole('dialog', { name: 'Approve this change' })
      ).toBeVisible();
    },
    copied: async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Copy a one-time link', exact: true })
        .click();
      await expect(diff(loaded)).toBeVisible();
    },
    address: async (loaded) => {
      await loaded
        .getByLabel('New address', { exact: true })
        .fill('annie.easley@acme.example');
      await loaded
        .locator('form', {
          has: loaded.getByLabel('New address', { exact: true }),
        })
        .getByRole('button', { name: 'Review the change' })
        .click();
      await expect(diff(loaded)).toBeVisible();
    },
    subject: async (loaded) => {
      const form = loaded.getByRole('form', {
        name: 'Link an enterprise subject',
      });
      await form
        .getByLabel('Issuer', { exact: true })
        .fill('https://idp.acme.example');
      await form.getByLabel('Subject', { exact: true }).fill('00u9z8y7x6w5');
      await form.getByRole('button', { name: 'Review the change' }).click();
      await expect(diff(loaded)).toBeVisible();
    },
  };
  for (const prepare of Object.values(steps)) {
    await checkPage(page, target.url, { id: target.id, prepare });
  }
  const invited = CONSOLE_CREDENTIALS_INVITED as NonNullable<
    typeof CONSOLE_CREDENTIALS_INVITED
  >;
  await checkPage(page, invited.url, {
    id: invited.id,
    prepare: async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Mail a link', exact: true })
        .click();
      await expect(diff(loaded)).toBeVisible();
    },
  });
});

// #683: the roles and groups screens, each form, confirmation and review a press opens: the new
// role's form (a client role) and its review, a write; a role's renaming with the step-up dialog
// over its diff, and its deletion's confirmation; the new group's form with an attribute, and its
// review with the step-up dialog; on a group's page, a role it carries, a member taken out, its
// settings and its deletion's confirmation; on an account's Roles and Groups tabs, a role assigned
// and a group left. Nothing is saved: the step-up dialog is scanned before Continue, and a write's
// review before Save, so the fake realm is left as it was.
const CONSOLE_REALM_ROLES = TARGETS.find(
  (target) => target.id === 'admin-console/roles'
);
const CONSOLE_REALM_ROLE = TARGETS.find(
  (target) => target.id === 'admin-console/role'
);
const CONSOLE_GROUP_LIST = TARGETS.find(
  (target) => target.id === 'admin-console/groups'
);
const CONSOLE_GROUP = TARGETS.find(
  (target) => target.id === 'admin-console/group'
);
const CONSOLE_USER_ROLES = TARGETS.find(
  (target) => target.id === 'admin-console/user-roles'
);
const CONSOLE_USER_GROUPS = TARGETS.find(
  (target) => target.id === 'admin-console/user-groups'
);

test('admin-console, the roles and groups screens’ forms, confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_REALM_ROLES === undefined,
    'the admin console is not among the apps checked'
  );
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const stepUp = async (loaded: Page) => {
    await expect(diff(loaded)).toBeVisible();
    await loaded.getByRole('button', { name: 'Save changes' }).click();
    await expect(
      loaded.getByRole('dialog', { name: 'Approve this change' })
    ).toBeVisible();
  };
  const checks: ReadonlyArray<{
    readonly target: (typeof TARGETS)[number] | undefined;
    readonly steps: ReadonlyArray<(loaded: Page) => Promise<void>>;
  }> = [
    {
      target: CONSOLE_REALM_ROLES,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'New role', exact: true })
            .click();
          const form = loaded.getByRole('form', { name: 'New role' });
          await form.getByLabel('Kind', { exact: true }).selectOption('client');
          await expect(
            form.getByLabel('Client', { exact: true })
          ).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'New role', exact: true })
            .click();
          const form = loaded.getByRole('form', { name: 'New role' });
          await form.getByLabel('Name', { exact: true }).fill('auditor');
          await form.getByRole('button', { name: 'Review the change' }).click();
          await expect(diff(loaded)).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_REALM_ROLE,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'Change the role' });
          await form.getByLabel('Name', { exact: true }).fill('help-desk');
          await form.getByRole('button', { name: 'Review the change' }).click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Delete role', exact: true })
            .click();
          await expect(
            loaded.getByRole('alertdialog', {
              name: 'Delete the role support?',
            })
          ).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_GROUP_LIST,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'New group', exact: true })
            .click();
          const form = loaded.getByRole('form', { name: 'New group' });
          await form.getByLabel('Name', { exact: true }).fill('Reviewers');
          await form.getByRole('button', { name: 'Add an attribute' }).click();
          await form
            .getByLabel('Attribute 1 name', { exact: true })
            .fill('team');
          await form
            .getByLabel('Attribute 1 value', { exact: true })
            .fill('review');
          await expect(
            form.getByRole('button', { name: 'Remove attribute 1' })
          ).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'New group', exact: true })
            .click();
          const form = loaded.getByRole('form', { name: 'New group' });
          await form.getByLabel('Name', { exact: true }).fill('Reviewers');
          await form.getByRole('checkbox', { name: 'Default group' }).check();
          await form.getByRole('button', { name: 'Review the change' }).click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_GROUP,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Review the change' })
            .first()
            .click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Take out Grace Hopper' })
            .click();
          await expect(diff(loaded)).toBeVisible();
        },
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'Change the group' });
          await form
            .getByLabel('Description', { exact: true })
            .fill('The help desk');
          await form.getByRole('button', { name: 'Review the change' }).click();
          await expect(diff(loaded)).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Delete group', exact: true })
            .click();
          await expect(
            loaded.getByRole('alertdialog', {
              name: 'Delete the group Support team?',
            })
          ).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_USER_ROLES,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Review the change' })
            .click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_USER_GROUPS,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Leave Support team' })
            .click();
          await expect(diff(loaded)).toBeVisible();
        },
      ],
    },
  ];
  for (const { target, steps } of checks) {
    const shown = target as NonNullable<typeof target>;
    for (const prepare of steps) {
      await checkPage(page, shown.url, { id: shown.id, prepare });
    }
  }
});

// #702: the scope catalog screens, each form, confirmation and review a press opens: the new
// scope's form with a second language and the client picker's results, and its review with the
// step-up dialog; a scope's change, previewed, with the step-up dialog over its diff, and its
// deletion's confirmation. Nothing is saved: the step-up dialog is scanned before Continue, so the
// fake realm is left as it was.
const CONSOLE_SCOPES = TARGETS.find(
  (target) => target.id === 'admin-console/scopes'
);
const CONSOLE_SCOPE = TARGETS.find(
  (target) => target.id === 'admin-console/scope'
);

test('admin-console, the scope catalog screens’ forms, confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_SCOPES === undefined,
    'the admin console is not among the apps checked'
  );
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const stepUp = async (loaded: Page) => {
    await expect(diff(loaded)).toBeVisible();
    await loaded.getByRole('button', { name: 'Save changes' }).click();
    await expect(
      loaded.getByRole('dialog', { name: 'Approve this change' })
    ).toBeVisible();
  };
  const checks: ReadonlyArray<{
    readonly target: (typeof TARGETS)[number] | undefined;
    readonly steps: ReadonlyArray<(loaded: Page) => Promise<void>>;
  }> = [
    {
      target: CONSOLE_SCOPES,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'New scope', exact: true })
            .click();
          const form = loaded.getByRole('form', { name: 'New scope' });
          await form.getByRole('button', { name: 'Add a language' }).click();
          await form.getByLabel('Language 1', { exact: true }).fill('de');
          await form
            .getByRole('radio', { name: 'Only the clients listed below' })
            .check();
          await form.getByLabel('Find a client', { exact: true }).fill('docs');
          await expect(
            form.getByRole('button', { name: 'Add docs-app' })
          ).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'New scope', exact: true })
            .click();
          const form = loaded.getByRole('form', { name: 'New scope' });
          await form.getByLabel('Scope', { exact: true }).fill('files:read');
          await form
            .getByLabel('English (en)', { exact: true })
            .fill('Read your files');
          await form.getByRole('checkbox', { name: 'Sensitive' }).check();
          await form.getByRole('button', { name: 'Review the change' }).click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_SCOPE,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'Change the scope' });
          await form
            .getByLabel('English (en)', { exact: true })
            .fill('Read and list your invoices');
          await form.getByRole('button', { name: 'Review the change' }).click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Remove scope', exact: true })
            .click();
          await expect(
            loaded.getByRole('alertdialog', {
              name: 'Remove the scope invoices:read?',
            })
          ).toBeVisible();
        },
      ],
    },
  ];
  for (const { target, steps } of checks) {
    const shown = target as NonNullable<typeof target>;
    for (const prepare of steps) {
      await checkPage(page, shown.url, { id: shown.id, prepare });
    }
  }
});

// #705: a resource server's page, each form, confirmation and review a press opens: the approval
// of one waiting for an admin, previewed, with the step-up dialog over its diff; a change of its
// scopes, with a scope added and opened to listed clients, under review; and its deletion's
// confirmation. Nothing is saved: the step-up dialog is scanned before Continue, so the fake realm
// is left as it was.
const CONSOLE_RESOURCE_SERVER = TARGETS.find(
  (target) => target.id === 'admin-console/resource-server'
);

test('admin-console, a resource server’s decisions, form, confirmation and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_RESOURCE_SERVER === undefined,
    'the admin console is not among the apps checked'
  );
  const shown = CONSOLE_RESOURCE_SERVER as NonNullable<
    typeof CONSOLE_RESOURCE_SERVER
  >;
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const stepUp = async (loaded: Page) => {
    await expect(diff(loaded)).toBeVisible();
    await loaded.getByRole('button', { name: 'Save changes' }).click();
    await expect(
      loaded.getByRole('dialog', { name: 'Approve this change' })
    ).toBeVisible();
  };
  const steps: ReadonlyArray<(loaded: Page) => Promise<void>> = [
    async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Approve', exact: true })
        .click();
      await stepUp(loaded);
    },
    async (loaded) => {
      const form = loaded.getByRole('form', {
        name: 'Change the resource server',
      });
      await form.getByRole('button', { name: 'Add a scope' }).click();
      await form.getByLabel('Scope 3', { exact: true }).fill('notes:share');
      await form
        .getByLabel('What scope 3 asks to allow', { exact: true })
        .fill('Share your notes');
      await form
        .getByRole('checkbox', { name: 'Scope 3 is sensitive' })
        .check();
      await form
        .getByRole('radio', { name: 'Only the clients listed below' })
        .check();
      await form.getByLabel('Find a client', { exact: true }).fill('docs');
      await form.getByRole('button', { name: 'Add docs-app' }).click();
      await form.getByRole('button', { name: 'Review the change' }).click();
      await stepUp(loaded);
    },
    async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Delete resource server', exact: true })
        .click();
      await expect(
        loaded.getByRole('alertdialog', {
          name: 'Delete the resource server https://notes.example.com/mcp?',
        })
      ).toBeVisible();
    },
  ];
  for (const prepare of steps) {
    await checkPage(page, shown.url, { id: shown.id, prepare });
  }
});

// #704: the Mappers tab of a client's page, each form, confirmation, review and answer a press
// opens: the editor refusing a reserved claim, with the list of the claims no mapper writes open;
// a new group mapper and a change of a mapper, each with the step-up dialog over its diff; a
// mapper's deletion's confirmation; and the preview's claims for an account. Nothing is saved: the
// step-up dialog is scanned before Continue, and a preview writes nothing, so the fake realm is
// left as it was.
const CONSOLE_CLIENT_MAPPERS = TARGETS.find(
  (target) => target.id === 'admin-console/client/mappers'
);

test('admin-console, the token mappers’ editor, reviews, confirmation and preview', async ({
  page,
}) => {
  test.skip(
    CONSOLE_CLIENT_MAPPERS === undefined,
    'the admin console is not among the apps checked'
  );
  const shown = CONSOLE_CLIENT_MAPPERS as NonNullable<
    typeof CONSOLE_CLIENT_MAPPERS
  >;
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const stepUp = async (loaded: Page) => {
    await expect(diff(loaded)).toBeVisible();
    await loaded.getByRole('button', { name: 'Save changes' }).click();
    await expect(
      loaded.getByRole('dialog', { name: 'Approve this change' })
    ).toBeVisible();
  };
  const steps: ReadonlyArray<(loaded: Page) => Promise<void>> = [
    async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Add a mapper', exact: true })
        .click();
      const form = loaded.getByRole('form', { name: 'New mapper' });
      await form.getByLabel('Name', { exact: true }).fill('Mail');
      await form.getByLabel('Claim', { exact: true }).fill('E-mail');
      await form.getByRole('button', { name: 'Review the change' }).click();
      await expect(
        form.getByRole('list', { name: 'Reserved claims' })
      ).toBeVisible();
    },
    async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Add a mapper', exact: true })
        .click();
      const form = loaded.getByRole('form', { name: 'New mapper' });
      await form.getByLabel('Name', { exact: true }).fill('Groups');
      await form.getByLabel('Type', { exact: true }).selectOption('group');
      await form.getByLabel('Claim', { exact: true }).fill('groups');
      await form.getByRole('button', { name: 'Review the change' }).click();
      await stepUp(loaded);
    },
    async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Edit Department', exact: true })
        .click();
      const form = loaded.getByRole('form', {
        name: 'Change the mapper Department',
      });
      await form.getByRole('button', { name: 'Add a member' }).click();
      await form.getByLabel('Member 1 inside it', { exact: true }).fill('name');
      await form
        .getByLabel('Transform', { exact: true })
        .selectOption('uppercase');
      await form.getByRole('button', { name: 'Review the change' }).click();
      await stepUp(loaded);
    },
    async (loaded) => {
      await loaded
        .getByRole('button', { name: 'Delete Department', exact: true })
        .click();
      await expect(
        loaded.getByRole('alertdialog', {
          name: 'Delete the mapper Department?',
        })
      ).toBeVisible();
    },
    async (loaded) => {
      const preview = loaded.locator('[data-mapper-preview]');
      await preview
        .getByLabel('Find an account', { exact: true })
        .fill('Grace');
      await preview
        .getByRole('button', { name: 'Find accounts', exact: true })
        .click();
      await preview.getByRole('radio').first().check();
      await preview
        .getByRole('button', { name: 'Preview the claims', exact: true })
        .click();
      await expect(preview.locator('[data-preview-claims]')).toBeVisible();
    },
  ];
  for (const prepare of steps) {
    await checkPage(page, shown.url, { id: shown.id, prepare });
  }
});

// #714: the identity provider screens, each form, confirmation, review and answer a press opens:
// the list with a provider moved and the new order under review; the new provider's form with
// every field refused, and filled, with endpoints set by hand, under review; a provider's change
// of issuer, which ends the links of its accounts, asked first; its test's answer; turning it off
// and its deletion's confirmation; and a mapper's editor and confirmation. Nothing is saved: the
// step-up dialog is scanned before Continue, a sealed secret is stored nowhere and a test writes
// nothing, so the fake realm is left as it was.
const CONSOLE_PROVIDERS = TARGETS.find(
  (target) => target.id === 'admin-console/identity-providers'
);
const CONSOLE_NEW_PROVIDER = TARGETS.find(
  (target) => target.id === 'admin-console/new-identity-provider'
);
const CONSOLE_PROVIDER = TARGETS.find(
  (target) => target.id === 'admin-console/identity-provider'
);
const CONSOLE_PROVIDER_MAPPERS = TARGETS.find(
  (target) => target.id === 'admin-console/identity-provider/acme-mappers'
);

test('admin-console, the identity provider screens’ forms, confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_PROVIDERS === undefined,
    'the admin console is not among the apps checked'
  );
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const stepUp = async (loaded: Page) => {
    await expect(diff(loaded)).toBeVisible();
    await loaded.getByRole('button', { name: 'Save changes' }).click();
    await expect(
      loaded.getByRole('dialog', { name: 'Approve this change' })
    ).toBeVisible();
  };
  const checks: ReadonlyArray<{
    readonly target: (typeof TARGETS)[number] | undefined;
    readonly steps: ReadonlyArray<(loaded: Page) => Promise<void>>;
  }> = [
    {
      target: CONSOLE_PROVIDERS,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Move Partner network up' })
            .click();
          await loaded
            .getByRole('button', { name: 'Review the new order' })
            .click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_NEW_PROVIDER,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'The new provider' });
          await form.getByRole('radio', { name: 'Set by hand' }).check();
          await form
            .getByLabel('Icon', { exact: true })
            .selectOption({ label: 'Upload a PNG' });
          await form.getByRole('button', { name: 'Review the change' }).click();
          await expect(
            form.getByText('Choose a PNG file, or another icon.')
          ).toBeVisible();
        },
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'The new provider' });
          await form.getByLabel('Name', { exact: true }).fill('Northwind');
          await form.getByLabel('Alias', { exact: true }).fill('northwind');
          await form
            .getByLabel('Issuer', { exact: true })
            .fill('https://login.northwind.example');
          await form.getByLabel('Client ID', { exact: true }).fill('qauth');
          await form
            .getByLabel('Client secret', { exact: true })
            .fill('a client secret');
          await form.getByRole('radio', { name: 'Set by hand' }).check();
          for (const [label, path] of [
            ['Authorization endpoint', 'authorize'],
            ['Token endpoint', 'token'],
            ['Key set (JWKS)', 'keys'],
          ] as const) {
            await form
              .getByLabel(label, { exact: true })
              .fill(`https://login.northwind.example/${path}`);
          }
          await form.getByText('More OpenID Connect settings').click();
          await form.getByRole('button', { name: 'Review the change' }).click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_PROVIDER,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', {
            name: 'Change this provider',
          });
          await form
            .getByLabel('Issuer', { exact: true })
            .fill('https://other.example');
          await form.getByRole('button', { name: 'Review the change' }).click();
          await expect(form.locator('[data-unlink]')).toBeVisible();
          await expect(form.getByText('Tick the box to go on')).toBeVisible();
        },
        async (loaded) => {
          const check = loaded.locator('[data-provider-test]');
          await check
            .getByRole('button', { name: 'Test the provider' })
            .click();
          await expect(check.locator('[data-test-ok="true"]')).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Turn off', exact: true })
            .click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Delete the provider', exact: true })
            .click();
          await expect(
            loaded.getByRole('alertdialog', {
              name: 'Delete Example Workforce?',
            })
          ).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_PROVIDER_MAPPERS,
      steps: [
        async (loaded) => {
          await loaded.getByText('The default mappers').click();
          await loaded
            .getByRole('button', { name: 'Add a mapper', exact: true })
            .click();
          const form = loaded.getByRole('form', { name: 'New mapper' });
          await form.getByRole('button', { name: 'Review the change' }).click();
          await expect(form.getByText('Give the mapper a name')).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Edit Department', exact: true })
            .click();
          const form = loaded.getByRole('form', {
            name: 'Change the mapper Department',
          });
          await form
            .getByLabel('Transform', { exact: true })
            .selectOption('uppercase');
          await form.getByRole('button', { name: 'Review the change' }).click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Delete Department', exact: true })
            .click();
          await expect(
            loaded.getByRole('alertdialog', {
              name: 'Delete the mapper Department?',
            })
          ).toBeVisible();
        },
      ],
    },
  ];
  for (const { target, steps } of checks) {
    const shown = target as NonNullable<typeof target>;
    for (const prepare of steps) {
      await checkPage(page, shown.url, { id: shown.id, prepare });
    }
  }
});

// #1509: the webhook screens, each form, confirmation and review a press opens: the new webhook's
// form with every field refused, and filled, under review; a webhook's change to picked event
// types; its test, its rotation and its deletion's confirmation; and a delivery sent again, beside
// its attempts. Nothing is saved: the step-up dialog is scanned before Continue, so the fake realm
// is left as it was. The dialog that shows a secret needs an approval: csp.e2e.ts opens it.
const CONSOLE_NEW_WEBHOOK = TARGETS.find(
  (target) => target.id === 'admin-console/new-webhook'
);
const CONSOLE_WEBHOOK = TARGETS.find(
  (target) => target.id === 'admin-console/webhook'
);
const CONSOLE_DELIVERIES = TARGETS.find(
  (target) => target.id === 'admin-console/webhook/deliveries'
);

test('admin-console, the webhook screens’ forms, confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_WEBHOOK === undefined,
    'the admin console is not among the apps checked'
  );
  const stepUp = async (loaded: Page) => {
    await expect(
      loaded.getByRole('table', { name: 'The changes this save makes' })
    ).toBeVisible();
    await loaded.getByRole('button', { name: 'Save changes' }).click();
    await expect(
      loaded.getByRole('dialog', { name: 'Approve this change' })
    ).toBeVisible();
  };
  const checks: ReadonlyArray<{
    readonly target: (typeof TARGETS)[number] | undefined;
    readonly steps: ReadonlyArray<(loaded: Page) => Promise<void>>;
  }> = [
    {
      target: CONSOLE_NEW_WEBHOOK,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'The new webhook' });
          await form
            .getByLabel('Destination', { exact: true })
            .fill('http://hooks.example');
          await form.getByRole('button', { name: 'Review the change' }).click();
          await expect(
            form.getByText('Pick at least one event type.')
          ).toBeVisible();
        },
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'The new webhook' });
          await form
            .getByLabel('Destination', { exact: true })
            .fill('https://hooks.example/qauth');
          await form
            .getByRole('radio', { name: 'Every event, new types too' })
            .check();
          await form.getByRole('button', { name: 'Review the change' }).click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_WEBHOOK,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'Change the webhook' });
          await form
            .getByRole('radio', { name: 'Only the event types I pick' })
            .check();
          await form.getByText('What people and apps do').click();
          await form
            .getByRole('checkbox', { name: 'Signed in', exact: true })
            .check();
          await form.getByRole('button', { name: 'Review the change' }).click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Send a test event' })
            .click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Make a new secret' })
            .click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Delete the webhook', exact: true })
            .click();
          await expect(
            loaded.getByRole('alertdialog', { name: 'Delete this webhook?' })
          ).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_DELIVERIES,
      steps: [
        async (loaded) => {
          await loaded.getByText('2 attempts', { exact: true }).last().click();
          await loaded
            .getByRole('button', { name: /^Send again/ })
            .first()
            .click();
          await stepUp(loaded);
        },
      ],
    },
  ];
  for (const { target, steps } of checks) {
    const shown = target as NonNullable<typeof target>;
    for (const prepare of steps) {
      await checkPage(page, shown.url, { id: shown.id, prepare });
    }
  }
});

// #701: the client screens, each form, confirmation and review a press opens: a token lifetime
// longer than the realm's, refused in the form; a change of the environment, previewed, with the
// step-up dialog over its diff; the client's own sign-in policy, refused and loosened, and a
// service-account role taken away (#1511); a new secret's and all access revoked's reviews with the step-up
// dialog; a session's end and the client's deletion, each asked first; and the full form's new
// client under review. Nothing is saved: every step-up dialog is scanned before Continue, so the
// fake realm is left as it was.
const CONSOLE_CLIENT = TARGETS.find(
  (target) => target.id === 'admin-console/client'
);
const CONSOLE_CLIENT_MACHINE_ROLES = TARGETS.find(
  (target) => target.id === 'admin-console/client/machine-roles'
);
const CONSOLE_CLIENT_CREDENTIALS = TARGETS.find(
  (target) => target.id === 'admin-console/client/credentials'
);
const CONSOLE_CLIENT_SESSIONS = TARGETS.find(
  (target) => target.id === 'admin-console/client/sessions'
);
const CONSOLE_CLIENT_DANGER = TARGETS.find(
  (target) => target.id === 'admin-console/client/danger'
);
const CONSOLE_NEW_CLIENT_FORM = TARGETS.find(
  (target) => target.id === 'admin-console/new-client/advanced'
);

test('admin-console, the client screens’ forms, confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_CLIENT === undefined,
    'the admin console is not among the apps checked'
  );
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const stepUp = async (loaded: Page) => {
    await expect(diff(loaded)).toBeVisible();
    await loaded.getByRole('button', { name: 'Save changes' }).click();
    await expect(
      loaded.getByRole('dialog', { name: 'Approve this change' })
    ).toBeVisible();
  };
  const review = (loaded: Page, form: string) =>
    loaded
      .getByRole('form', { name: form, exact: true })
      .getByRole('button', { name: 'Review the change' })
      .click();
  const checks: ReadonlyArray<{
    readonly target: (typeof TARGETS)[number] | undefined;
    readonly steps: ReadonlyArray<(loaded: Page) => Promise<void>>;
  }> = [
    {
      target: CONSOLE_CLIENT,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('textbox', {
              name: 'Access token lifetime (seconds)',
              exact: true,
            })
            .fill('999999');
          await review(loaded, 'Settings');
          await expect(
            loaded.getByText(/lifetime may only be shorter/)
          ).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('combobox', { name: 'Environment', exact: true })
            .selectOption('staging');
          await review(loaded, 'Settings');
          await stepUp(loaded);
        },
        // Its own sign-in policy (#1511): the refusal of a window longer than the realm's, then
        // MFA put back to the realm's, which loosens it.
        async (loaded) => {
          await loaded
            .getByRole('checkbox', { name: /Every method the realm allows/ })
            .check();
          await loaded
            .getByRole('textbox', {
              name: 'Fresh sign-in window for this client (seconds)',
            })
            .fill('99999');
          await review(loaded, 'Sign-in to this client');
          await expect(
            loaded.getByText('The form has a problem')
          ).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('combobox', { name: 'MFA for this client', exact: true })
            .selectOption('');
          await review(loaded, 'Sign-in to this client');
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_CLIENT_MACHINE_ROLES,
      steps: [
        async (loaded) => {
          await loaded.getByRole('button', { name: 'Remove support' }).click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_CLIENT_CREDENTIALS,
      steps: [
        async (loaded) => {
          await loaded.getByRole('button', { name: 'Add a secret' }).click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_CLIENT_SESSIONS,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Revoke all access…' })
            .click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'End the session of Ada Lovelace' })
            .click();
          await expect(loaded.getByRole('alertdialog')).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_CLIENT_DANGER,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Delete the client' })
            .click();
          await expect(
            loaded.getByRole('alertdialog', { name: 'Delete docs-app?' })
          ).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Suspend the client' })
            .click();
          await stepUp(loaded);
        },
      ],
    },
    {
      target: CONSOLE_NEW_CLIENT_FORM,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('textbox', { name: 'Name', exact: true })
            .fill('Ledger');
          await loaded
            .getByRole('button', { name: 'Review the change' })
            .click();
          await stepUp(loaded);
        },
      ],
    },
  ];
  for (const { target, steps } of checks) {
    const shown = target as NonNullable<typeof target>;
    for (const prepare of steps) {
      await checkPage(page, shown.url, { id: shown.id, prepare });
    }
  }
});

// #707: the review of a realm file's import, which its script shows once a file is picked: the
// plan's table (a client created, a security change), then the step-up dialog over it. Nothing is
// applied: the dialog is scanned before Continue, so the fake realm is left as it was. The
// promotion's plan, which the server renders, is a registered state of its own.
const CONSOLE_REALM_FILE_IMPORT = TARGETS.find(
  (target) => target.id === 'admin-console/realm-file-import'
);

test('admin-console, a realm file’s plan and the step-up dialog over it', async ({
  page,
}) => {
  test.skip(
    CONSOLE_REALM_FILE_IMPORT === undefined,
    'the admin console is not among the apps checked'
  );
  const shown = CONSOLE_REALM_FILE_IMPORT as NonNullable<
    typeof CONSOLE_REALM_FILE_IMPORT
  >;
  const pick = async (loaded: Page) => {
    await loaded.getByLabel('Realm file', { exact: true }).setInputFiles({
      name: 'Operator.realm.json',
      mimeType: 'application/json',
      buffer: Buffer.from(
        JSON.stringify({
          format: 'urn:qauth:realm-file:v1-rc.0',
          realm: 'Operator',
          clients: [
            {
              client_id: 'reports',
              name: 'Reports',
              grant_types: ['client_credentials'],
              token_endpoint_auth_method: 'client_secret_basic',
            },
          ],
        })
      ),
    });
    await expect(
      loaded.getByRole('table', { name: 'Changes', exact: true })
    ).toBeVisible();
  };
  for (const prepare of [
    pick,
    async (loaded: Page) => {
      await pick(loaded);
      await loaded.getByRole('button', { name: 'Apply this plan' }).click();
      await expect(
        loaded.getByRole('dialog', { name: 'Approve the import of this plan' })
      ).toBeVisible();
    },
  ]) {
    await checkPage(page, shown.url, { id: shown.id, prepare });
  }
});

// #1505: the realm screens, each form, confirmation and review a press opens: the new realm's form
// with both fields refused, and its review with the step-up dialog; an endpoint host's refusal on
// its field, a removal's review and the disabling's; a sandbox's form refused, and its review; and
// the deletion's confirmation. The admin API refuses the one change saved (a host another realm
// has), so the fake realm is left as it was. The two screens in simple mode, which no address
// opens for the admin every check is, are read as the admin whose grant names the operator realm
// alone.
const CONSOLE_NEW_REALM = TARGETS.find(
  (target) => target.id === 'admin-console/new-realm'
);
const CONSOLE_REALM = TARGETS.find(
  (target) => target.id === 'admin-console/realm'
);
const CONSOLE_REALM_SANDBOX = TARGETS.find(
  (target) => target.id === 'admin-console/realm/sandbox'
);
const CONSOLE_REALM_DISABLED = TARGETS.find(
  (target) => target.id === 'admin-console/realm/disabled'
);

test('admin-console, the realm screens’ forms, confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_NEW_REALM === undefined,
    'the admin console is not among the apps checked'
  );
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const review = async (form: Locator) => {
    await form.getByRole('button', { name: 'Review the change' }).click();
  };
  const checks: ReadonlyArray<{
    readonly target: (typeof TARGETS)[number] | undefined;
    readonly steps: ReadonlyArray<(loaded: Page) => Promise<void>>;
  }> = [
    {
      target: CONSOLE_NEW_REALM,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'Name and issuer' });
          await form
            .getByLabel('Issuer', { exact: true })
            .fill('https://*.initech.example');
          await review(form);
          await expect(form.locator('[data-field-error]')).toHaveCount(2);
        },
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'Name and issuer' });
          await form.getByLabel('Name', { exact: true }).fill('Initech');
          await form
            .getByLabel('Issuer', { exact: true })
            .fill('https://initech.example');
          await review(form);
          await expect(diff(loaded)).toBeVisible();
          await loaded.getByRole('button', { name: 'Save changes' }).click();
          await expect(
            loaded.getByRole('dialog', { name: 'Approve this change' })
          ).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_REALM,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', {
            name: 'Add an endpoint host',
          });
          await form
            .getByLabel('Endpoint host', { exact: true })
            .fill('globex.example');
          await review(form);
          await loaded.getByRole('button', { name: 'Save changes' }).click();
          await expect(form.locator('[data-field-error]')).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Remove auth.acme.internal' })
            .click();
          await expect(diff(loaded)).toBeVisible();
        },
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Disable realm', exact: true })
            .click();
          await expect(diff(loaded)).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_REALM_DISABLED,
      steps: [
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'Create the sandbox' });
          await review(form);
          await expect(form.locator('[data-field-error]')).toHaveCount(2);
        },
        async (loaded) => {
          const form = loaded.getByRole('form', { name: 'Create the sandbox' });
          await form
            .getByLabel('Name', { exact: true })
            .fill('Umbrella sandbox');
          await form
            .getByLabel('Issuer', { exact: true })
            .fill('https://sandbox.umbrella.example');
          await review(form);
          await expect(diff(loaded)).toBeVisible();
        },
      ],
    },
    {
      target: CONSOLE_REALM_SANDBOX,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Delete realm', exact: true })
            .click();
          await expect(
            loaded.getByRole('alertdialog', {
              name: 'Delete the realm Acme sandbox?',
            })
          ).toBeVisible();
        },
      ],
    },
  ];
  for (const { target, steps } of checks) {
    const shown = target as NonNullable<typeof target>;
    for (const prepare of steps) {
      await checkPage(page, shown.url, { id: shown.id, prepare });
    }
  }
});

test('admin-console, the realm screens in simple mode', async ({ page }) => {
  test.skip(
    CONSOLE_NEW_REALM === undefined,
    'the admin console is not among the apps checked'
  );
  const { origin } = new URL(
    (CONSOLE_NEW_REALM as NonNullable<typeof CONSOLE_NEW_REALM>).url
  );
  const signIn = `${origin}/__checks/sign-in?as=6c7d8e9f-0a1b-4c2d-8e3f-4a5b6c7d8e9f`;
  expect((await page.request.post(signIn)).status()).toBe(204);
  for (const path of ['/realms', '/realms/new']) {
    await checkPage(page, `${origin}${path}`, {
      prepare: async (loaded) => {
        await expect(loaded.locator('[data-split-first]')).toBeVisible();
      },
    });
  }
});

// #700: required actions, each confirmation and review a press opens: on an account's Required
// actions tab, an action's review, and a clearance's confirmation and its review; on a group's
// page, the confirmation of an action required of every member and its review. Each is a write:
// its review is scanned before Save, so the fake realm is left as it was.
const CONSOLE_REQUIRED_ACTIONS = TARGETS.find(
  (target) => target.id === 'admin-console/user-required-actions'
);

test('admin-console, the required actions’ confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_REQUIRED_ACTIONS === undefined || CONSOLE_GROUP === undefined,
    'the admin console is not among the apps checked'
  );
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const tab = CONSOLE_REQUIRED_ACTIONS as NonNullable<
    typeof CONSOLE_REQUIRED_ACTIONS
  >;
  const group = CONSOLE_GROUP as NonNullable<typeof CONSOLE_GROUP>;
  const clearConfirmation = async (loaded: Page) => {
    await loaded
      .getByRole('button', {
        name: 'Clear the required action Register a passkey',
      })
      .click();
    const dialog = loaded.getByRole('alertdialog', {
      name: 'Clear Register a passkey?',
    });
    await expect(dialog).toBeVisible();
    return dialog;
  };
  const tabSteps: ReadonlyArray<(loaded: Page) => Promise<void>> = [
    async (loaded) => {
      await loaded
        .getByRole('region', { name: 'Require an action' })
        .getByRole('button', { name: 'Review the change' })
        .click();
      await expect(diff(loaded)).toBeVisible();
    },
    async (loaded) => {
      await clearConfirmation(loaded);
    },
    async (loaded) => {
      const dialog = await clearConfirmation(loaded);
      await dialog
        .getByRole('button', { name: 'Clear the action', exact: true })
        .click();
      await expect(diff(loaded)).toBeVisible();
    },
  ];
  for (const prepare of tabSteps) {
    await checkPage(page, tab.url, { id: tab.id, prepare });
  }
  const jobConfirmation = async (loaded: Page) => {
    const section = loaded.getByRole('region', {
      name: 'Require an action of every member',
    });
    await section
      .getByLabel('Action', { exact: true })
      .selectOption('setup_passkey');
    await section.getByRole('button', { name: 'Review the change' }).click();
    const dialog = loaded.getByRole('alertdialog', {
      name: 'Require “Register a passkey” of every member of Support team?',
    });
    await expect(dialog).toBeVisible();
    return dialog;
  };
  const groupSteps: ReadonlyArray<(loaded: Page) => Promise<void>> = [
    async (loaded) => {
      await jobConfirmation(loaded);
    },
    async (loaded) => {
      const dialog = await jobConfirmation(loaded);
      await dialog
        .getByRole('button', { name: 'Require of every member', exact: true })
        .click();
      await expect(diff(loaded)).toBeVisible();
    },
  ];
  for (const prepare of groupSteps) {
    await checkPage(page, group.url, { id: group.id, prepare });
  }
});

// #695: the realm settings screens, each review and error a press or an edit opens: the sessions
// screen with an access-token lifetime edited and its diff; the email screen's diff of a new
// sender, the step-up dialog over it, and the diff of a new SMTP password, sealed first; the brand
// screen with the light colours ticked and their contrast, and dark colours under 4.5:1 and their
// error; the localization screen with one override, and with one that drops its placeholder.
// Nothing is saved, so the fake realm is left as it was.
const consoleSettings = (screen: string) =>
  TARGETS.find((target) => target.id === `admin-console/settings-${screen}`);
const CONSOLE_SESSIONS = consoleSettings('sessions');
const CONSOLE_EMAIL = consoleSettings('email');
const CONSOLE_BRAND = consoleSettings('brand');
const CONSOLE_LOCALIZATION = consoleSettings('localization');

test('admin-console, the realm settings screens’ reviews, dialog and errors', async ({
  page,
}) => {
  test.skip(
    CONSOLE_SESSIONS === undefined ||
      CONSOLE_EMAIL === undefined ||
      CONSOLE_BRAND === undefined ||
      CONSOLE_LOCALIZATION === undefined,
    'the admin console is not among the apps checked'
  );
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const review = async (loaded: Page) => {
    await loaded.getByRole('button', { name: 'Review the change' }).click();
    await expect(diff(loaded)).toBeVisible();
  };
  const steps: ReadonlyArray<
    readonly [
      NonNullable<typeof CONSOLE_SESSIONS>,
      (loaded: Page) => Promise<void>,
    ]
  > = [
    [
      CONSOLE_SESSIONS as NonNullable<typeof CONSOLE_SESSIONS>,
      async (loaded) => {
        await loaded
          .getByRole('spinbutton', {
            name: 'Access token lifetime (seconds)',
            exact: true,
          })
          .fill('600');
        await review(loaded);
      },
    ],
    ...(['diff', 'dialog'] as const).map(
      (step) =>
        [
          CONSOLE_EMAIL as NonNullable<typeof CONSOLE_EMAIL>,
          async (loaded: Page) => {
            await loaded
              .getByRole('textbox', { name: 'Sender address', exact: true })
              .fill('no-reply@example.com');
            await review(loaded);
            if (step === 'dialog') {
              await loaded
                .getByRole('button', { name: 'Save changes' })
                .click();
              await expect(
                loaded.getByRole('dialog', { name: 'Approve this change' })
              ).toBeVisible();
            }
          },
        ] as const
    ),
    [
      CONSOLE_EMAIL as NonNullable<typeof CONSOLE_EMAIL>,
      async (loaded) => {
        await loaded
          .locator('[data-setting="mail.smtp.password"] input[type="password"]')
          .fill('a new SMTP password');
        await review(loaded);
      },
    ],
    [
      CONSOLE_BRAND as NonNullable<typeof CONSOLE_BRAND>,
      async (loaded) => {
        const light = loaded.locator('[data-setting="brand.colors.light"]');
        await light.getByLabel('Use the realm’s own colours').check();
        await expect(light.locator('output[data-contrast]')).toContainText(
          'Contrast'
        );
      },
    ],
    [
      CONSOLE_BRAND as NonNullable<typeof CONSOLE_BRAND>,
      async (loaded) => {
        const dark = loaded.locator('[data-setting="brand.colors.dark"]');
        await dark.getByLabel('Use the realm’s own colours').check();
        await dark.getByLabel(/^Background/).fill('#000000');
        await dark.getByLabel(/^Primary/).fill('#333333');
        await expect(dark).toContainText('they must be at least 4.5:1 apart');
        await expect(
          loaded.getByRole('button', { name: 'Review the change' })
        ).toBeDisabled();
      },
    ],
    ...(['override', 'missing-placeholder'] as const).map(
      (step) =>
        [
          CONSOLE_LOCALIZATION as NonNullable<typeof CONSOLE_LOCALIZATION>,
          async (loaded: Page) => {
            await loaded
              .getByLabel('Message to override', { exact: true })
              .fill('ui.setting-row.default');
            await loaded
              .getByRole('button', { name: 'Add override', exact: true })
              .click();
            const override = loaded.getByLabel('ui.setting-row.default', {
              exact: true,
            });
            await expect(override).toHaveValue(
              'The default is {defaultValue}.'
            );
            if (step === 'missing-placeholder') {
              await override.fill('The default is fixed.');
              await expect(
                loaded.getByText(
                  'Keep the placeholders of QAuth’s text: {defaultValue}.'
                )
              ).toBeVisible();
            }
          },
        ] as const
    ),
  ];
  for (const [target, prepare] of steps) {
    await checkPage(page, target.url, { id: target.id, prepare });
  }
});

// #696: the sign-in, brute-force, environment and self-registration screens, each review, dialog
// and error an edit opens: the MFA policy raised and its diff; every sign-in method unticked and
// its error; a lockout under the floor and its error; the environment ceiling loosened, its diff and
// the step-up dialog over it; a denied domain that is no domain and its error. Nothing is saved,
// so the fake realm is left as it was.
const CONSOLE_SIGN_IN = consoleSettings('sign-in');
const CONSOLE_BRUTE_FORCE = consoleSettings('brute-force');
const CONSOLE_ENVIRONMENT = consoleSettings('environment');
const CONSOLE_SELF_REGISTRATION = consoleSettings('self-registration');

test('admin-console, the sign-in policy screens’ reviews, dialog and errors', async ({
  page,
}) => {
  test.skip(
    CONSOLE_SIGN_IN === undefined ||
      CONSOLE_BRUTE_FORCE === undefined ||
      CONSOLE_ENVIRONMENT === undefined ||
      CONSOLE_SELF_REGISTRATION === undefined,
    'the admin console is not among the apps checked'
  );
  type Target = NonNullable<typeof CONSOLE_SIGN_IN>;
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const review = async (loaded: Page) => {
    await loaded.getByRole('button', { name: 'Review the change' }).click();
    await expect(diff(loaded)).toBeVisible();
  };
  const steps: ReadonlyArray<
    readonly [Target, (loaded: Page) => Promise<void>]
  > = [
    [
      CONSOLE_SIGN_IN as Target,
      async (loaded) => {
        await loaded
          .getByRole('combobox', { name: 'MFA policy', exact: true })
          .selectOption('required');
        await review(loaded);
      },
    ],
    [
      CONSOLE_SIGN_IN as Target,
      async (loaded) => {
        // The setting's row: its label names both the row and the fieldset in it.
        const methods = loaded.locator('[data-setting="signIn.methods"]');
        for (const name of [
          'Password',
          'Passkey',
          'Wallet',
          'Upstream provider',
        ]) {
          await methods.getByRole('checkbox', { name, exact: true }).uncheck();
        }
        await expect(methods).toContainText('Choose at least one.');
        await expect(
          loaded.getByRole('button', { name: 'Review the change' })
        ).toBeDisabled();
      },
    ],
    [
      CONSOLE_BRUTE_FORCE as Target,
      async (loaded) => {
        await loaded
          .getByRole('spinbutton', {
            name: 'Longest wait (seconds)',
            exact: true,
          })
          .fill('899');
        await expect(
          loaded.getByRole('button', { name: 'Review the change' })
        ).toBeDisabled();
      },
    ],
    ...(['diff', 'dialog'] as const).map(
      (step) =>
        [
          CONSOLE_ENVIRONMENT as Target,
          async (loaded: Page) => {
            await loaded
              .getByRole('combobox', {
                name: 'Environment ceiling',
                exact: true,
              })
              .selectOption('development');
            await review(loaded);
            if (step === 'dialog') {
              await loaded
                .getByRole('button', { name: 'Save changes' })
                .click();
              await expect(
                loaded.getByRole('dialog', { name: 'Approve this change' })
              ).toBeVisible();
            }
          },
        ] as const
    ),
    [
      CONSOLE_SELF_REGISTRATION as Target,
      async (loaded) => {
        await loaded
          .getByRole('textbox', { name: 'Denied domains', exact: true })
          .fill('not a domain');
        await expect(
          loaded.getByRole('button', { name: 'Review the change' })
        ).toBeDisabled();
      },
    ],
  ];
  for (const [target, prepare] of steps) {
    await checkPage(page, target.url, { id: target.id, prepare });
  }
});

// #695: the brand screen's logo section with a logo shown, uploaded through its file field: a PNG of
// one pixel, which the fake admin API stores as it came. The upload goes to the tenant realm's brand
// page (`?realm=`), so no other check of the brand page, which shows the operator realm, sees it. The
// second scheme's scan opens the page with the logo stored already.
const TENANT_REALM_ID = '7d1e2f3a-4b5c-4d6e-8f70-81a2b3c4d5e6';
const ONE_PIXEL_PNG = Buffer.from(
  'iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk+M9QDwADhgGAWjR9awAAAABJRU5ErkJggg==',
  'base64'
);
test('admin-console, the brand screen’s logo section with a logo shown', async ({
  page,
}) => {
  test.skip(
    CONSOLE_BRAND === undefined,
    'the admin console is not among the apps checked'
  );
  const brand = CONSOLE_BRAND as NonNullable<typeof CONSOLE_BRAND>;
  const url = new URL(brand.url);
  url.searchParams.set('realm', TENANT_REALM_ID);
  await checkPage(page, url.toString(), {
    id: brand.id,
    prepare: async (loaded) => {
      const light = loaded.locator('[data-brand-logo="light"]');
      const picture = light.getByRole('img', { name: 'Logo for light mode' });
      if ((await picture.count()) === 0) {
        await light.getByLabel('Upload a light mode logo (PNG)').setInputFiles({
          name: 'logo.png',
          mimeType: 'image/png',
          buffer: ONE_PIXEL_PNG,
        });
        await expect(light.getByRole('status')).toHaveText('Logo saved.');
      }
      await expect(picture).toBeVisible();
      // The picture loaded from the console's own origin, under its policy.
      await expect
        .poll(() =>
          picture.evaluate((image) => (image as HTMLImageElement).naturalWidth)
        )
        .toBe(1);
    },
  });
});

// #1511: a client's logo section with a logo shown, uploaded through its file field as the brand
// logo above is. The upload goes to Acme's portal, which no registered page shows.
test('admin-console, a client’s logo section with a logo shown', async ({
  page,
}) => {
  test.skip(
    CONSOLE_CLIENT === undefined,
    'the admin console is not among the apps checked'
  );
  const shown = CONSOLE_CLIENT as NonNullable<typeof CONSOLE_CLIENT>;
  const url = new URL(
    '/clients/c1000000-0000-4000-8000-000000000011',
    shown.url
  );
  url.searchParams.set('realm', TENANT_REALM_ID);
  await checkPage(page, url.toString(), {
    id: shown.id,
    prepare: async (loaded) => {
      const section = loaded.locator('[data-client-logo]');
      const picture = section.getByRole('img', { name: 'Logo of Acme portal' });
      if ((await picture.count()) === 0) {
        await section.getByLabel('Upload a client logo (PNG)').setInputFiles({
          name: 'logo.png',
          mimeType: 'image/png',
          buffer: ONE_PIXEL_PNG,
        });
        await expect(section.getByRole('status')).toHaveText('Logo saved.');
      }
      await expect(picture).toBeVisible();
      await expect
        .poll(() =>
          picture.evaluate((image) => (image as HTMLImageElement).naturalWidth)
        )
        .toBe(1);
    },
  });
});

// #1510: the keys and realm sessions screens, each confirmation and review a press opens: a key's
// rotation with the step-up dialog over its diff; its emergency retirement's confirmation, which
// asks for the realm's name, and its review; and the sign-out of the whole realm, refused for a
// time in the future, confirmed for a time in the past, and its review with the step-up dialog.
// Nothing is saved: the step-up dialog is scanned before Continue, so the fake realm is left as it
// was.
const CONSOLE_KEY = TARGETS.find((target) => target.id === 'admin-console/key');
const CONSOLE_REALM_SESSIONS = TARGETS.find(
  (target) => target.id === 'admin-console/realm-sessions'
);

test('admin-console, the keys and realm sessions screens’ confirmations and reviews', async ({
  page,
}) => {
  test.skip(
    CONSOLE_KEY === undefined || CONSOLE_REALM_SESSIONS === undefined,
    'the admin console is not among the apps checked'
  );
  const key = CONSOLE_KEY as NonNullable<typeof CONSOLE_KEY>;
  const sessions = CONSOLE_REALM_SESSIONS as NonNullable<
    typeof CONSOLE_REALM_SESSIONS
  >;
  const diff = (loaded: Page) =>
    loaded.getByRole('table', { name: 'The changes this save makes' });
  const stepUp = async (loaded: Page) => {
    await expect(diff(loaded)).toBeVisible();
    await loaded.getByRole('button', { name: 'Save changes' }).click();
    await expect(
      loaded.getByRole('dialog', { name: 'Approve this change' })
    ).toBeVisible();
  };
  /** The confirmation `open` opens, with the realm's name typed. */
  const typed = async (loaded: Page, name: string | RegExp) => {
    const dialog = loaded.getByRole('alertdialog', { name });
    await expect(dialog).toBeVisible();
    const phrase = await dialog.locator('label code').innerText();
    await dialog.getByRole('textbox').fill(phrase);
    return dialog;
  };
  const retirement = async (loaded: Page) => {
    await loaded
      .getByRole('button', { name: 'Retire this key', exact: true })
      .click();
    return typed(loaded, /^Retire a key of .+\?$/);
  };
  const since = (loaded: Page) =>
    loaded.getByLabel('Only what was used since (UTC, optional)');
  const signOut = async (loaded: Page) => {
    await loaded
      .getByRole('button', { name: 'Sign the realm out', exact: true })
      .click();
  };
  const checks: ReadonlyArray<{
    readonly target: (typeof TARGETS)[number];
    readonly steps: ReadonlyArray<(loaded: Page) => Promise<void>>;
  }> = [
    {
      target: key,
      steps: [
        async (loaded) => {
          await loaded
            .getByRole('button', { name: 'Rotate now', exact: true })
            .click();
          await stepUp(loaded);
        },
        async (loaded) => {
          await retirement(loaded);
        },
        async (loaded) => {
          const dialog = await retirement(loaded);
          await dialog
            .getByRole('button', { name: 'Retire the key', exact: true })
            .click();
          await expect(diff(loaded)).toBeVisible();
        },
      ],
    },
    {
      target: sessions,
      steps: [
        async (loaded) => {
          await since(loaded).fill('2999-01-01T00:00');
          await signOut(loaded);
          await expect(
            loaded.getByText('Give a time in the past.')
          ).toBeVisible();
          await expect(since(loaded)).toBeFocused();
        },
        async (loaded) => {
          await since(loaded).fill('2026-11-20T00:00');
          await signOut(loaded);
          const dialog = await typed(loaded, /^Sign .+ out\?$/);
          await expect(dialog).toContainText('Every session used since');
        },
        async (loaded) => {
          await signOut(loaded);
          const dialog = await typed(loaded, /^Sign .+ out\?$/);
          await expect(dialog).toContainText(
            'Every session of the realm ends.'
          );
          await dialog
            .getByRole('button', { name: 'Sign the realm out', exact: true })
            .click();
          await stepUp(loaded);
        },
      ],
    },
  ];
  for (const { target, steps } of checks) {
    for (const prepare of steps) {
      await checkPage(page, target.url, { id: target.id, prepare });
    }
  }
});
