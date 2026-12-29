import { expect, test } from '@playwright/test';

import { checkPhone, PHONE_WIDTHS } from '../src/phone.js';
import { inLocaleOf, TARGETS } from './targets.js';

// No sideways scroll, 24 by 24 targets and nothing cut off at 200% text, at 360 and 320 px.
for (const target of TARGETS) {
  inLocaleOf(target, () => {
    for (const width of PHONE_WIDTHS) {
      test(`${target.id} (${target.path}) at ${width} px`, async ({ page }) => {
        await checkPhone(page, target.url, width, { id: target.id });
      });
    }
  });
}

// #688: the account console's "Sign out everywhere" confirmation, which a press opens, at 360 and
// 320 px. Nothing is confirmed: it would end the one session every check of the console shares.
const ACCOUNT_SESSIONS = TARGETS.find(
  (target) => target.id === 'account-console/sessions'
);
for (const width of PHONE_WIDTHS) {
  test(`account-console/sessions, the sign out everywhere dialog at ${width} px`, async ({
    page,
  }) => {
    test.skip(
      ACCOUNT_SESSIONS === undefined,
      'the account console is not among the apps checked'
    );
    const sessions = ACCOUNT_SESSIONS as NonNullable<typeof ACCOUNT_SESSIONS>;
    await checkPhone(page, sessions.url, width, {
      id: sessions.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('button', { name: 'Sign out everywhere…' })
          .click();
        await expect(
          loaded.getByRole('alertdialog', { name: 'Sign out everywhere?' })
        ).toBeVisible();
      },
    });
  });
}

// #689: the account console's "This wasn't me" confirmation, which a press opens, at 360 and
// 320 px. Nothing is reported: a report would end a session of the one person every check of the
// console shares.
const ACCOUNT_SECURITY_LOG = TARGETS.find(
  (target) => target.id === 'account-console/security-log'
);
for (const width of PHONE_WIDTHS) {
  test(`account-console/security-log, the this wasn’t me dialog at ${width} px`, async ({
    page,
  }) => {
    test.skip(
      ACCOUNT_SECURITY_LOG === undefined,
      'the account console is not among the apps checked'
    );
    const log = ACCOUNT_SECURITY_LOG as NonNullable<
      typeof ACCOUNT_SECURITY_LOG
    >;
    await checkPhone(page, log.url, width, {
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
}

// #691: the account console's "Remove access" confirmation, which a press opens, at 360 and 320 px.
// Nothing is removed: every check of the console shares the one person's apps.
const ACCOUNT_APPS = TARGETS.find(
  (target) => target.id === 'account-console/connected-apps'
);
for (const width of PHONE_WIDTHS) {
  test(`account-console/connected-apps, the remove access dialog at ${width} px`, async ({
    page,
  }) => {
    test.skip(
      ACCOUNT_APPS === undefined,
      'the account console is not among the apps checked'
    );
    const apps = ACCOUNT_APPS as NonNullable<typeof ACCOUNT_APPS>;
    await checkPhone(page, apps.url, width, {
      id: apps.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('button', { name: 'Remove access' })
          .first()
          .click();
        await expect(
          loaded.getByRole('alertdialog', { name: "Remove this app's access?" })
        ).toBeVisible();
      },
    });
  });
}

// #692: the account console's account deletion dialog, which the typed word and a press open, at 360
// and 320 px. Nothing is deleted: every check of the console shares the one person's account.
const ACCOUNT_DELETION = TARGETS.find(
  (target) => target.id === 'account-console/security-delete-account'
);
for (const width of PHONE_WIDTHS) {
  test(`account-console/security-delete-account, the delete account dialog at ${width} px`, async ({
    page,
  }) => {
    test.skip(
      ACCOUNT_DELETION === undefined,
      'the account console is not among the apps checked'
    );
    const deletion = ACCOUNT_DELETION as NonNullable<typeof ACCOUNT_DELETION>;
    await checkPhone(page, deletion.url, width, {
      id: deletion.id,
      prepare: async (loaded) => {
        await loaded.getByLabel('Type “delete” to confirm').fill('delete');
        await loaded.getByRole('button', { name: 'Delete account…' }).click();
        await expect(
          loaded.getByRole('alertdialog', {
            name: 'Delete your account for good?',
          })
        ).toBeVisible();
      },
    });
  });
}

// #686: the account console's passkey dialogs, which a press opens, at 360 and 320 px: the rename
// and the removal's confirmation. Nothing is sent: the passkeys are the checks' preview.
const ACCOUNT_PASSKEYS = TARGETS.find(
  (target) => target.id === 'account-console/security-passkeys/with-passkeys'
);
for (const width of PHONE_WIDTHS) {
  for (const [opener, dialogRole, dialogName] of [
    ['Rename', 'dialog', 'Rename passkey'],
    ['Remove', 'alertdialog', 'Remove Blue security key?'],
  ] as const) {
    test(`account-console/security-passkeys, the ${opener.toLowerCase()} dialog at ${width} px`, async ({
      page,
    }) => {
      test.skip(
        ACCOUNT_PASSKEYS === undefined,
        'the account console is not among the apps checked'
      );
      const passkeys = ACCOUNT_PASSKEYS as NonNullable<typeof ACCOUNT_PASSKEYS>;
      await checkPhone(page, passkeys.url, width, {
        id: passkeys.id,
        prepare: async (loaded) => {
          await loaded
            .getByRole('listitem')
            .filter({
              has: loaded.getByRole('heading', { name: 'Blue security key' }),
            })
            .getByRole('button', { name: opener })
            .click();
          await expect(
            loaded.getByRole(dialogRole, { name: dialogName })
          ).toBeVisible();
        },
      });
    });
  }
}

// #1507: the account console's dialog that asks before a linked account is removed, at 360 and
// 320 px. Nothing is sent: the links are the checks' preview.
const LINKED_SIGN_INS = TARGETS.find(
  (target) => target.id === 'account-console/security-linked-sign-ins/linked'
);
for (const width of PHONE_WIDTHS) {
  test(`account-console/security-linked-sign-ins, the remove dialog at ${width} px`, async ({
    page,
  }) => {
    test.skip(
      LINKED_SIGN_INS === undefined,
      'the account console is not among the apps checked'
    );
    const shown = LINKED_SIGN_INS as NonNullable<typeof LINKED_SIGN_INS>;
    await checkPhone(page, shown.url, width, {
      id: shown.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('listitem')
          .filter({
            has: loaded.getByRole('heading', { name: 'Example Work' }),
          })
          .getByRole('button', { name: 'Remove' })
          .click();
        await expect(
          loaded.getByRole('alertdialog', { name: 'Remove Example Work?' })
        ).toBeVisible();
      },
    });
  });
}

// #687: the account console's authenticator app and recovery codes dialogs, which a press opens,
// at 360 and 320 px: the removal of the app and a new set of codes. Nothing is sent: the accounts
// are the checks' preview.
for (const width of PHONE_WIDTHS) {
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
    test(`${id.split('/').slice(0, 2).join('/')}, the ${opener.toLowerCase()} dialog at ${width} px`, async ({
      page,
    }) => {
      test.skip(
        target === undefined,
        'the account console is not among the apps checked'
      );
      const shown = target as NonNullable<typeof target>;
      await checkPhone(page, shown.url, width, {
        id: shown.id,
        prepare: async (loaded) => {
          await loaded
            .getByRole('button', { name: opener, exact: true })
            .click();
          await expect(
            loaded.getByRole('alertdialog', { name: dialogName })
          ).toBeVisible();
        },
      });
    });
  }
}

// #690: the account console's address page at 360 and 320 px, with the answer its script says
// under the field once a press sends an address that is none: nothing is sent.
for (const width of PHONE_WIDTHS) {
  const target = TARGETS.find(
    (candidate) => candidate.id === 'account-console/profile-address'
  );
  test(`account-console/profile-address, a refused address at ${width} px`, async ({
    page,
  }) => {
    test.skip(
      target === undefined,
      'the account console is not among the apps checked'
    );
    const shown = target as NonNullable<typeof target>;
    await checkPhone(page, shown.url, width, {
      id: shown.id,
      prepare: async (loaded) => {
        await loaded.getByLabel('New email address').fill('not an address');
        await loaded
          .getByRole('button', { name: 'Send code', exact: true })
          .click();
        await expect(
          loaded.getByText('Enter an email address, such as name@example.com.')
        ).toBeVisible();
      },
    });
  });
}

// #1505: the admin console's realm screens at 360 and 320 px, as no address opens them: the
// deletion's typed confirmation, a new realm's review, and the two screens in simple mode, read as
// the admin whose grant names the operator realm alone. Nothing is saved.
const CONSOLE_NEW_REALM = TARGETS.find(
  (target) => target.id === 'admin-console/new-realm'
);
const CONSOLE_REALM_SANDBOX = TARGETS.find(
  (target) => target.id === 'admin-console/realm/sandbox'
);
for (const width of PHONE_WIDTHS) {
  test(`admin-console/realm, the deletion’s confirmation at ${width} px`, async ({
    page,
  }) => {
    test.skip(
      CONSOLE_REALM_SANDBOX === undefined,
      'the admin console is not among the apps checked'
    );
    const shown = CONSOLE_REALM_SANDBOX as NonNullable<
      typeof CONSOLE_REALM_SANDBOX
    >;
    await checkPhone(page, shown.url, width, {
      id: shown.id,
      prepare: async (loaded) => {
        await loaded
          .getByRole('button', { name: 'Delete realm', exact: true })
          .click();
        await expect(
          loaded.getByRole('alertdialog', {
            name: 'Delete the realm Acme sandbox?',
          })
        ).toBeVisible();
      },
    });
  });

  test(`admin-console/new-realm, its review at ${width} px`, async ({
    page,
  }) => {
    test.skip(
      CONSOLE_NEW_REALM === undefined,
      'the admin console is not among the apps checked'
    );
    const shown = CONSOLE_NEW_REALM as NonNullable<typeof CONSOLE_NEW_REALM>;
    await checkPhone(page, shown.url, width, {
      id: shown.id,
      prepare: async (loaded) => {
        const form = loaded.getByRole('form', { name: 'Name and issuer' });
        await form.getByLabel('Name', { exact: true }).fill('Initech');
        await form
          .getByLabel('Issuer', { exact: true })
          .fill('https://initech.example');
        await form.getByRole('button', { name: 'Review the change' }).click();
        await expect(
          loaded.getByRole('table', { name: 'The changes this save makes' })
        ).toBeVisible();
      },
    });
  });

  test(`admin-console, the realm screens in simple mode at ${width} px`, async ({
    page,
  }) => {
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
      await checkPhone(page, `${origin}${path}`, width, {
        prepare: async (loaded) => {
          await expect(loaded.locator('[data-split-first]')).toBeVisible();
        },
      });
    }
  });
}
