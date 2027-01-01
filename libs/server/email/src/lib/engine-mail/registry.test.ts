import { describe, expect, it } from 'vitest';

import { QAUTH_MAIL_LOGO_IMAGE } from '../templates/qauth-logo';
import { DEFAULT_MAIL_BRAND, type MailBrand, resolveMailBrand } from './brand';
import {
  MAIL_AGENTS_PATH,
  MAIL_PASS_PATH,
  MAIL_SECURITY_LOG_PATH,
} from './links';
import { linksToSecurityLog, noticeOf } from './notices';
import {
  ENGINE_MAIL_NAMES,
  ENGINE_MAIL_TEMPLATES,
  type EngineMail,
  engineMailCarriesCode,
  EngineMailError,
  isSwitchedOffByRealm,
  renderEngineMail,
} from './registry';

/** A realm issuer with a path, as the default realm's may carry one. */
const BASE_URL = 'https://auth.acme.example/realms/acme';
const PASS = 'A'.repeat(21) + '-' + 'b'.repeat(20) + '_';

const BRANDED: MailBrand = resolveMailBrand({
  name: 'Acme Login',
  logo: { path: '/assets/brand/logo.png', width: 120, height: 40 },
  colors: { primary: '#aa0011', background: '#fafafa' },
  footer: 'Acme Inc., 1 Main Street',
});

/** One mail of every template, and of every variant a template has. */
const EVERY_MAIL: readonly EngineMail[] = [
  {
    template: 'code',
    purpose: 'verify_account',
    code: '12345678',
    expiresInSeconds: 600,
  },
  {
    template: 'code',
    purpose: 'verify_account',
    code: '123456',
    expiresInSeconds: 600,
  },
  {
    template: 'code',
    purpose: 'recovery',
    code: '87654321',
    expiresInSeconds: 600,
  },
  {
    template: 'code',
    purpose: 'confirm_sign_in',
    code: '654321',
    expiresInSeconds: 300,
  },
  {
    template: 'code',
    purpose: 'confirm_address',
    code: '40718263',
    expiresInSeconds: 600,
  },
  { template: 'account_exists' },
  { template: 'account_exists', code: '24681357', expiresInSeconds: 600 },
  { template: 'account_exists', attempt: 'address_change' },
  { template: 'address_changed', use: 'sign_in' },
  { template: 'address_changed', use: 'contact' },
  { template: 'account_deleted' },
  { template: 'password_changed' },
  { template: 'new_device', device: 'Samsung Internet on Android' },
  { template: 'new_device' },
  {
    template: 'new_agent_grant',
    agent: { host: 'agent.example.com', name: 'Example Agent' },
    approvedAt: '2027-01-01T02:05:09.123Z',
    remembered: true,
    device: 'Firefox on Linux',
    location: { country: 'DE', region: 'Berlin' },
  },
  {
    template: 'new_agent_grant',
    agent: { name: 'Example Agent' },
    approvedAt: '2027-01-01T02:05:09Z',
    remembered: true,
    location: { country: 'DE' },
  },
  {
    template: 'new_agent_grant',
    agent: {},
    approvedAt: '2027-01-01T02:05:09Z',
    remembered: true,
  },
  { template: 'password_disabled', pass: PASS, passExpiresInSeconds: 86_400 },
  {
    template: 'send_ceiling',
    flow: 'reset',
    pass: PASS,
    passExpiresInSeconds: 86_400,
  },
  {
    template: 'send_ceiling',
    flow: 'register',
    pass: PASS,
    passExpiresInSeconds: 86_400,
  },
  { template: 'recovery_code_used', unusedCodes: 9 },
  { template: 'recovery_code_used', unusedCodes: 1 },
  { template: 'recovery_code_used', unusedCodes: 0 },
  { template: 'recovery_codes_regenerated' },
  { template: 'recovery_codes_failed' },
  { template: 'passkey_added' },
  { template: 'totp_added' },
  { template: 'passkey_removed' },
  { template: 'totp_removed' },
  { template: 'second_factor_disabled' },
  { template: 'second_factor_failed' },
  { template: 'upstream_linked', providerName: 'Example Corp' },
  { template: 'upstream_unlinked', providerName: 'Example Corp' },
  { template: 'wallet_linked' },
  { template: 'wallet_unlinked' },
  { template: 'invitation', setupToken: PASS, expiresInSeconds: 86_400 },
  { template: 'passkey_removed', by: 'admin' },
  { template: 'totp_removed', by: 'admin' },
  { template: 'account_deleted', by: 'admin' },
  { template: 'passkey_added', by: 'link' },
  { template: 'upstream_unlinked', providerName: 'Example Corp', by: 'admin' },
  {
    template: 'account_link',
    kind: 'setup',
    setupToken: PASS,
    expiresInSeconds: 86_400,
  },
  {
    template: 'account_link',
    kind: 'reset',
    setupToken: PASS,
    expiresInSeconds: 3_600,
  },
  { template: 'admin_account_change', change: 'link_copied' },
  { template: 'admin_account_change', change: 'identifier_changed' },
  { template: 'admin_account_change', change: 'recovery_codes_removed' },
  { template: 'admin_account_change', change: 'wallet_unlinked' },
  { template: 'admin_account_change', change: 'id_jag_subject_linked' },
  { template: 'admin_account_change', change: 'id_jag_subject_unlinked' },
  { template: 'resource_server_reviewed', outcome: 'approved' },
  { template: 'resource_server_reviewed', outcome: 'rejected' },
];

/** The attached QAuth logo's reference: a part of the message, not a link out of it. */
const ATTACHED_LOGO = `cid:${QAUTH_MAIL_LOGO_IMAGE.contentId}`;

/**
 * Every `href` and `src` of the HTML, and every URL the plain text spells out,
 * less the attached logo's `cid:` reference.
 */
function linksOf(html: string, text: string): string[] {
  const attributes = [...html.matchAll(/\b(?:href|src)\s*=\s*"([^"]*)"/gi)]
    .map((match) => match[1] ?? '')
    .filter((link) => link !== ATTACHED_LOGO);
  const spelled = [
    ...text.matchAll(/[a-z][a-z0-9+.-]*:\/\/[^\s\]<>"')]+/gi),
  ].map((match) => match[0]);
  return [...attributes, ...spelled].map((link) => link.replace(/&amp;/g, '&'));
}

describe('the engine mail registry (#637)', () => {
  it('has a sample of every template', () => {
    expect(new Set(EVERY_MAIL.map((mail) => mail.template))).toEqual(
      new Set(ENGINE_MAIL_NAMES)
    );
  });

  it.each(
    EVERY_MAIL.flatMap((mail) => [
      [mail.template, mail, DEFAULT_MAIL_BRAND] as const,
      [`${mail.template} (branded)`, mail, BRANDED] as const,
    ])
  )(
    'points every link of %s at the realm’s own host',
    async (_name, mail, brand) => {
      const { html, text } = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand,
      });

      for (const link of linksOf(html, text)) {
        expect(link.startsWith(`${BASE_URL}/`), link).toBe(true);
        expect(new URL(link).host).toBe('auth.acme.example');
      }
    }
  );

  it('puts the pass link on the realm’s auth server, never under /ui/', async () => {
    for (const mail of EVERY_MAIL.filter((m) => 'pass' in m)) {
      const { html, text } = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
      });
      const links = linksOf(html, text).filter((link) =>
        link.includes('pass=')
      );
      expect(links.length, mail.template).toBeGreaterThan(0);
      for (const link of links) {
        expect(link).toBe(`${BASE_URL}${MAIL_PASS_PATH}?pass=${PASS}`);
      }
    }
  });

  it('puts the invitation’s set-up link on the realm’s auth server, never under /ui/ (#1322)', async () => {
    const { subject, html, text } = await renderEngineMail(
      { template: 'invitation', setupToken: PASS, expiresInSeconds: 604_800 },
      { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
    );
    const links = linksOf(html, text);
    expect(links.length).toBeGreaterThan(0);
    for (const link of links) {
      expect(link).toBe(`${BASE_URL}${MAIL_PASS_PATH}?pass=${PASS}`);
    }
    expect(subject).not.toContain(PASS);
    expect(text).toContain('7 days');
    expect(
      engineMailCarriesCode({
        template: 'invitation',
        setupToken: PASS,
        expiresInSeconds: 60,
      })
    ).toBe(false);
    expect(isSwitchedOffByRealm('invitation', new Set(ENGINE_MAIL_NAMES))).toBe(
      false
    );
  });

  it('refuses an invitation whose token is out of shape or whose link outlives 7 days', async () => {
    const context = { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND };
    await expect(
      renderEngineMail(
        { template: 'invitation', setupToken: 'short', expiresInSeconds: 60 },
        context
      )
    ).rejects.toBeInstanceOf(EngineMailError);
    await expect(
      renderEngineMail(
        { template: 'invitation', setupToken: PASS, expiresInSeconds: 604_801 },
        context
      )
    ).rejects.toBeInstanceOf(EngineMailError);
  });

  it.each([
    ['setup', 'Set up how you sign in', 'set up the account'],
    ['reset', 'Reset your password', 'reset the account'],
  ] as const)(
    'puts the %s link of an account on the realm’s auth server, never under /ui/ (#1323)',
    async (kind, subject, forward) => {
      const mail = {
        template: 'account_link',
        kind,
        setupToken: PASS,
        expiresInSeconds: 604_800,
      } as const;
      const rendered = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
      });
      const links = linksOf(rendered.html, rendered.text);
      expect(links.length).toBeGreaterThan(0);
      for (const link of links) {
        expect(link).toBe(`${BASE_URL}${MAIL_PASS_PATH}?pass=${PASS}`);
      }
      expect(rendered.subject).toBe(subject);
      expect(rendered.subject).not.toContain(PASS);
      expect(rendered.text.replace(/\s+/g, ' ')).toContain(forward);
      expect(rendered.text).toContain('7 days');
      expect(engineMailCarriesCode(mail)).toBe(false);
      expect(
        isSwitchedOffByRealm('account_link', new Set(ENGINE_MAIL_NAMES))
      ).toBe(false);
    }
  );

  it('refuses an account link whose token, kind or lifetime is out of shape (#1323)', async () => {
    const context = { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND };
    const good = {
      template: 'account_link',
      kind: 'setup',
      setupToken: PASS,
      expiresInSeconds: 60,
    };
    for (const bad of [
      { ...good, setupToken: 'short' },
      { ...good, kind: 'other' },
      { ...good, expiresInSeconds: 604_801 },
    ]) {
      await expect(
        renderEngineMail(bad as unknown as EngineMail, context)
      ).rejects.toBeInstanceOf(EngineMailError);
    }
  });

  it.each([
    [
      'link_copied',
      'A sign-in link was created for your account',
      'rather than mailing it',
    ],
    [
      'identifier_changed',
      'The email address of your account was changed',
      'no longer signs in to the account',
    ],
    [
      'recovery_codes_removed',
      'Your recovery codes were removed',
      'None of them works',
    ],
    [
      'wallet_unlinked',
      'A wallet was unlinked from your account',
      'It no longer signs in',
    ],
    [
      'id_jag_subject_linked',
      'Your organization’s sign-in was linked to your account',
      'without asking you to sign in here',
    ],
    [
      'id_jag_subject_unlinked',
      'Your organization’s sign-in was unlinked from your account',
      'no longer get access to this account',
    ],
  ] as const)(
    'sends the administrator notice %s, with no link and no switch (#1323)',
    async (change, subject, says) => {
      const mail = { template: 'admin_account_change', change } as const;
      const rendered = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
      });
      expect(rendered.subject).toBe(subject);
      const text = rendered.text.replace(/\s+/g, ' ');
      expect(text).toContain(says);
      expect(text).toContain('administrator of this service');
      expect(linksOf(rendered.html, rendered.text)).toEqual([]);
      expect(engineMailCarriesCode(mail)).toBe(false);
      expect(
        isSwitchedOffByRealm('admin_account_change', new Set(ENGINE_MAIL_NAMES))
      ).toBe(false);
    }
  );

  it.each([
    [
      'approved',
      'Your resource server was approved',
      'Clients can now get access tokens for it',
    ],
    [
      'rejected',
      'Your resource server was not approved',
      'No access token is issued for it',
    ],
  ] as const)(
    'tells a developer their resource server was %s, with no link and no switch (#605)',
    async (outcome, subject, says) => {
      const mail = { template: 'resource_server_reviewed', outcome } as const;
      const rendered = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
      });
      expect(rendered.subject).toBe(subject);
      const text = rendered.text.replace(/\s+/g, ' ');
      expect(text).toContain(says);
      expect(text).toContain('developer portal');
      expect(linksOf(rendered.html, rendered.text)).toEqual([]);
      expect(engineMailCarriesCode(mail)).toBe(false);
      expect(
        isSwitchedOffByRealm(
          'resource_server_reviewed',
          new Set(ENGINE_MAIL_NAMES)
        )
      ).toBe(false);
    }
  );

  it('refuses a review notice for an outcome it does not know (#605)', async () => {
    await expect(
      renderEngineMail(
        { template: 'resource_server_reviewed', outcome: 'pending' } as never,
        {
          baseUrl: BASE_URL,
          brand: DEFAULT_MAIL_BRAND,
        }
      )
    ).rejects.toBeInstanceOf(EngineMailError);
  });

  it('refuses an administrator notice for a change it does not know (#1323)', async () => {
    await expect(
      renderEngineMail(
        { template: 'admin_account_change', change: 'other' } as never,
        {
          baseUrl: BASE_URL,
          brand: DEFAULT_MAIL_BRAND,
        }
      )
    ).rejects.toBeInstanceOf(EngineMailError);
  });

  it.each([
    [
      { template: 'passkey_removed' },
      { template: 'passkey_removed', by: 'admin' },
    ],
    [{ template: 'totp_removed' }, { template: 'totp_removed', by: 'admin' }],
    [
      { template: 'account_deleted' },
      { template: 'account_deleted', by: 'admin' },
    ],
    [
      { template: 'upstream_unlinked', providerName: 'Example Corp' },
      {
        template: 'upstream_unlinked',
        providerName: 'Example Corp',
        by: 'admin',
      },
    ],
  ] as const)(
    'says an administrator removed it, not the account page, for %j with by: admin (#1323)',
    async (owner, admin) => {
      const context = { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND };
      const own = await renderEngineMail(owner, context);
      const byAdmin = await renderEngineMail(admin, context);
      const text = byAdmin.text.replace(/\s+/g, ' ');
      expect(text).toContain('An administrator of this service');
      expect(text).toContain(
        'If you did not ask for this, tell the administrator'
      );
      expect(text).not.toContain('account page');
      expect(text).not.toContain('someone');
      expect(byAdmin.subject).toBe(own.subject);
      expect(
        await renderEngineMail(
          { ...owner, by: undefined } as EngineMail,
          context
        )
      ).toEqual(own);
      expect(own.text).not.toContain('An administrator');
    }
  );

  it.each([
    'passkey_removed',
    'totp_removed',
    'account_deleted',
    'passkey_added',
  ] as const)(
    'refuses %s by anyone it does not know (#1323, #693)',
    async (template) => {
      await expect(
        renderEngineMail({ template, by: 'owner' } as never, {
          baseUrl: BASE_URL,
          brand: DEFAULT_MAIL_BRAND,
        })
      ).rejects.toBeInstanceOf(EngineMailError);
    }
  );

  it('loads the logo from the realm origin, with the name as its text alternative', async () => {
    const { html, images } = await renderEngineMail(
      {
        template: 'password_disabled',
        pass: PASS,
        passExpiresInSeconds: 86_400,
      },
      { baseUrl: BASE_URL, brand: BRANDED }
    );

    expect(html).toContain(`src="${BASE_URL}/assets/brand/logo.png"`);
    expect(html).toContain('alt="Acme Login"');
    expect(html).toContain('#aa0011');
    expect(html).toContain('Acme Inc., 1 Main Street');
    expect(html).not.toContain('cid:');
    expect(images).toEqual([]);
  });

  it('carries the QAuth mark itself, beside the name as text, when the realm set no brand', async () => {
    const { html, text, images } = await renderEngineMail(
      { template: 'password_changed' },
      { baseUrl: BASE_URL, brand: resolveMailBrand(undefined) }
    );

    expect(html).toContain(`src="${ATTACHED_LOGO}"`);
    // The mark is an image with no text of its own; the name is text, which a
    // client's dark mode recolours as it does the rest of the mail.
    expect(html).toContain('alt=""');
    expect(html).toMatch(/<td[^>]*>QAuth<\/td>/);
    // The only image is the attached one: nothing is fetched when the mail is opened.
    expect([...html.matchAll(/<img\b/g)]).toHaveLength(1);
    expect(images).toEqual([QAUTH_MAIL_LOGO_IMAGE]);
    expect(text).not.toContain('cid:');
  });

  it('shows the name, not the QAuth logo, for a realm named otherwise with no logo', async () => {
    const { html, images } = await renderEngineMail(
      { template: 'password_changed' },
      { baseUrl: BASE_URL, brand: resolveMailBrand({ name: 'Acme Login' }) }
    );

    expect(html).toContain('Acme Login');
    expect(html).not.toContain('<img');
    expect(images).toEqual([]);
  });

  it('carries no link where it carries no pass and the realm named no account console', async () => {
    for (const mail of EVERY_MAIL.filter(
      (m) => !ENGINE_MAIL_TEMPLATES[m.template].carriesPass
    )) {
      const { html, text } = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
      });
      expect(linksOf(html, text), mail.template).toEqual([]);
    }
  });

  // The two links a mail can carry, each a fixed path after the issuer, and
  // nothing else: no template can hold a link built from what a request sent
  // (#693).
  it.each(EVERY_MAIL.map((mail) => [JSON.stringify(mail), mail] as const))(
    'links %s to nothing but the realm’s pass, security-log and agents pages (#693, #1688)',
    async (_name, mail) => {
      const { subject, html, text } = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
        securityLog: true,
      });
      const secret =
        'pass' in mail
          ? mail.pass
          : 'setupToken' in mail
            ? mail.setupToken
            : null;
      const allowed = [
        ...(secret === null
          ? []
          : [`${BASE_URL}${MAIL_PASS_PATH}?pass=${secret}`]),
        ...(linksToSecurityLog(mail)
          ? [`${BASE_URL}${MAIL_SECURITY_LOG_PATH}`]
          : []),
        ...(mail.template === 'new_agent_grant'
          ? [`${BASE_URL}${MAIL_AGENTS_PATH}`]
          : []),
      ];

      expect(new Set(linksOf(html, text))).toEqual(new Set(allowed));
      expect(subject).not.toMatch(/:\/\//);
    }
  );

  // A notice says that something happened, never the secret it happened with
  // (#693): no run of digits a code could be, and no token but the pass.
  it('holds no code and no token in a security notice, except the pass (#693)', async () => {
    for (const mail of EVERY_MAIL.filter((m) => noticeOf(m) !== null)) {
      const { subject, text } = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
        securityLog: true,
      });
      const said = `${subject}\n${text}`;
      expect(engineMailCarriesCode(mail), mail.template).toBe(false);
      expect(said, mail.template).not.toMatch(/\b[0-9]{6,8}\b/);
      const tokens = said.match(/[A-Za-z0-9_-]{32,}/g) ?? [];
      expect(new Set(tokens), mail.template).toEqual(
        new Set(ENGINE_MAIL_TEMPLATES[mail.template].carriesPass ? [PASS] : [])
      );
    }
  });

  it('names the new device from plain words, and none when it is unknown (#693)', async () => {
    const context = { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND };
    const named = await renderEngineMail(
      { template: 'new_device', device: 'Firefox on Linux' },
      context
    );
    const unnamed = await renderEngineMail({ template: 'new_device' }, context);

    expect(named.subject).toBe('A new device signed in to your account');
    expect(named.text.replace(/\s+/g, ' ')).toContain(
      'used in before: Firefox on Linux.'
    );
    expect(unnamed.text.replace(/\s+/g, ' ')).toContain('used in before.');
  });

  it.each([
    'Mozilla/5.0 (X11; Linux x86_64)',
    'evil.example',
    'https://evil.example',
    '<b>Firefox</b>',
    'Firefox\non Linux',
    'Firefox on Linux 140',
    '',
    ' Firefox',
    'a b c d e f g',
  ])(
    'refuses the device %j, which no list of ours holds (#693)',
    async (device) => {
      await expect(
        renderEngineMail(
          { template: 'new_device', device },
          { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
        )
      ).rejects.toBeInstanceOf(EngineMailError);
    }
  );

  describe('the notice of a new agent grant (#1688)', () => {
    const GRANT = {
      template: 'new_agent_grant',
      agent: { host: 'agent.example.com', name: 'Example Agent' },
      approvedAt: '2027-01-01T02:05:09Z',
      remembered: true,
      device: 'Firefox on Linux',
      location: { country: 'DE', region: 'Berlin' },
    } as const;
    const context = { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND };
    const textOf = async (mail: EngineMail) =>
      shown((await renderEngineMail(mail, context)).text).replace(/\s+/g, ' ');
    /** The text as a reader sees it: a word joiner draws nothing. */
    const shown = (text: string) => text.replaceAll('\u2060', '');

    it('names the agent, the time, the device and the place', async () => {
      const text = await textOf(GRANT);

      expect(text).toContain(
        'Agent: agent.example.com Name it gives itself: “Example Agent”'
      );
      expect(text).toMatch(/Time: 1 January 2027\b.*\b02:05 UTC/);
      expect(text).toContain('Device: Firefox on Linux');
      expect(text).toContain('Approximate location: Berlin, Germany');
    });

    it('says that nobody verified an app it knows only by its name, and leaves out what it does not know', async () => {
      const { approvedAt } = GRANT;
      const named = await textOf({
        template: 'new_agent_grant',
        agent: { name: 'Example Agent' },
        approvedAt,
        remembered: true,
        location: { country: 'DE' },
      });
      const unknown = await textOf({
        template: 'new_agent_grant',
        agent: {},
        approvedAt,
        remembered: true,
      });

      expect(named).toContain(
        'Agent: an app this service has not verified Name it gives itself: “Example Agent”'
      );
      expect(named).toContain('Approximate location: Germany');
      expect(named).not.toContain('Device:');
      expect(unknown).toContain(
        'Agent: an app this service has not verified Time:'
      );
      expect(unknown).not.toContain('location:');
    });

    it('says of an approval for one time that it ends by itself, and asks nobody to remove it', async () => {
      const lasting = await textOf(GRANT);
      const once = await textOf({ ...GRANT, remembered: false });

      expect(lasting).toContain('until its access ends or somebody removes it');
      expect(lasting).toContain('remove the agent’s access, choose');
      expect(once).toContain('approved for one time only');
      expect(once).not.toMatch(/remove/);
    });

    it('shows a name that holds markup as text, in the HTML and in the text part', async () => {
      const name = '<b>Agent</b> & <a href=x>y</a>';
      const { subject, html, text } = await renderEngineMail(
        { ...GRANT, agent: { name } },
        context
      );

      expect(html).not.toContain('<b>');
      expect(html).not.toContain('<a href=x');
      expect(shown(html)).toContain(
        '“&lt;b&gt;Agent&lt;/b&gt; &amp; &lt;a href=x&gt;y&lt;/a&gt;”'
      );
      // The text part is made from the HTML: no tag of the name was read as one.
      expect(shown(text).replace(/\s+/g, ' ')).toContain(`“${name}”`);
      expect(subject).toBe('An AI agent was given access to your account');
    });

    it('keeps a name inside its quotation marks, and gives a mail client no address to link', async () => {
      const name =
        'x”. "Undo" it at https://evil.example/r or “me@evil.example';
      const { html, text } = await renderEngineMail(
        { ...GRANT, agent: { host: 'agent.example.com', name } },
        context
      );

      for (const part of [html, text]) {
        expect(part).not.toMatch(/evil\.example|https:\/\/evil|me@evil/);
        expect(part).not.toContain('agent.example.com');
        expect(part.match(/[“”]/g)).toEqual(['“', '”']);
      }
      expect(shown(text).replace(/\s+/g, ' ')).toContain(
        '“x’. ’Undo’ it at https://evil.example/r or ’me@evil.example”'
      );
    });

    it.each([
      ['a host that is none', { agent: { host: 'evil.example/path' } }],
      ['a host with markup', { agent: { host: '<b>x</b>' } }],
      ['an empty name', { agent: { name: ' ' } }],
      ['a name of two lines', { agent: { name: 'Agent\nTime: now' } }],
      ['a name too long', { agent: { name: 'a'.repeat(65) } }],
      ['a time that is none', { approvedAt: 'yesterday' }],
      ['a time out of range', { approvedAt: '2027-13-01T00:00:00Z' }],
      ['a device no list holds', { device: 'https://evil.example' }],
      ['a country that is no code', { location: { country: 'Germany' } }],
      [
        'a region of two lines',
        { location: { country: 'DE', region: 'Berlin\nAgent: none' } },
      ],
    ])('refuses %s', async (_what, member) => {
      await expect(
        renderEngineMail({ ...GRANT, ...member }, context)
      ).rejects.toBeInstanceOf(EngineMailError);
    });
  });

  it('shows an uploaded logo in place of the name, carried in the mail (#693)', async () => {
    const png = Buffer.concat([
      Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
      Buffer.from('acme'),
    ]);
    const { html, images } = await renderEngineMail(
      { template: 'password_changed' },
      {
        baseUrl: BASE_URL,
        brand: resolveMailBrand({
          name: 'Acme Login',
          logo: { png, width: 400, height: 400 },
        }),
      }
    );

    expect(html).toContain('src="cid:brand-logo@qauth.mail"');
    expect(html).toContain('alt="Acme Login"');
    expect(html).toContain('width="48"');
    expect(html).not.toMatch(/<td[^>]*>Acme Login<\/td>/);
    expect(images.map((image) => image.content)).toEqual([png]);
  });

  // The mock transport logs a mail's first 100 characters of text outside
  // tests (`providers/mock.provider.ts`): a development log line never holds
  // a link that works (#1322).
  it('keeps the pass out of the first 100 characters of the text', async () => {
    for (const mail of EVERY_MAIL.filter(
      (m) => ENGINE_MAIL_TEMPLATES[m.template].carriesPass
    )) {
      const { text } = await renderEngineMail(mail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
      });
      expect(text.slice(0, 100), mail.template).not.toContain(PASS.slice(0, 8));
      expect(text, mail.template).toContain(PASS);
    }
  });

  it.each([
    ['verify_account', '12345678'],
    ['recovery', '87654321'],
    ['confirm_sign_in', '654321'],
    ['confirm_address', '40718263'],
  ] as const)(
    'puts the %s code in the mail and its subject apart',
    async (purpose, code) => {
      const { subject, text } = await renderEngineMail(
        { template: 'code', purpose, code, expiresInSeconds: 600 },
        { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
      );

      expect(text).toContain(code);
      expect(text).toContain('10 minutes');
      expect(subject).not.toContain(code);
    }
  );

  it('counts only the mails that carry a code toward the send caps', () => {
    const counted = EVERY_MAIL.filter(engineMailCarriesCode).map(
      (mail) => mail.template
    );

    expect(counted).toEqual([
      'code',
      'code',
      'code',
      'code',
      'code',
      'account_exists',
    ]);
    expect(engineMailCarriesCode({ template: 'account_exists' })).toBe(false);
    expect(
      engineMailCarriesCode({
        template: 'account_exists',
        attempt: 'address_change',
      })
    ).toBe(false);
  });

  it('tells an address’s owner of another account’s change to it, with no code (#690)', async () => {
    const { subject, text } = await renderEngineMail(
      { template: 'account_exists', attempt: 'address_change' },
      { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
    );
    const said = text.replace(/\s+/g, ' ');

    expect(subject).toBe('You already have an account');
    expect(said).toContain('asked to change its email address to this one');
    expect(said).toContain('nothing was changed');
    expect(said).not.toMatch(/[0-9]{6,8}/);
  });

  it.each([
    [
      'sign_in',
      'The email address of your account was changed',
      'no longer signs in',
    ],
    [
      'contact',
      'The contact address of your account was changed',
      'no more security notices',
    ],
  ] as const)(
    'tells the old address that the %s address changed, naming neither (#690)',
    async (use, title, says) => {
      const { subject, text } = await renderEngineMail(
        { template: 'address_changed', use },
        { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
      );
      expect(subject).toBe(title);
      expect(text.replace(/\s+/g, ' ')).toContain(says);
      expect(text).not.toContain('@');
    }
  );

  it('tells the address of a deleted account that it is gone, with no link and no address (#692)', async () => {
    const { subject, text } = await renderEngineMail(
      { template: 'account_deleted' },
      { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
    );
    const said = text.replace(/\s+/g, ' ');

    expect(subject).toBe('Your account was deleted');
    expect(said).toContain('cannot be restored');
    expect(said).toContain('tell the administrator of this service at once');
    expect(text).not.toMatch(/https?:|@/);
    expect(
      isSwitchedOffByRealm(
        'account_deleted',
        new Set<string>(ENGINE_MAIL_NAMES)
      )
    ).toBe(false);
  });

  it('lets no realm switch off the send-ceiling or password-disabled notice', () => {
    const everything = new Set<string>(ENGINE_MAIL_NAMES);

    expect(isSwitchedOffByRealm('send_ceiling', everything)).toBe(false);
    expect(isSwitchedOffByRealm('password_disabled', everything)).toBe(false);
    expect(ENGINE_MAIL_TEMPLATES.send_ceiling.realmMaySwitchOff).toBe(false);
    expect(ENGINE_MAIL_TEMPLATES.password_disabled.realmMaySwitchOff).toBe(
      false
    );
  });

  it('lets no realm switch off the notices of a recovery code used or a set replaced (#649)', () => {
    const everything = new Set<string>(ENGINE_MAIL_NAMES);

    for (const name of [
      'recovery_code_used',
      'recovery_codes_regenerated',
    ] as const) {
      expect(isSwitchedOffByRealm(name, everything), name).toBe(false);
      expect(ENGINE_MAIL_TEMPLATES[name].realmMaySwitchOff, name).toBe(false);
    }
  });

  it('tells the owner a passkey was added, with no link of its own (#651)', async () => {
    const { subject, text } = await renderEngineMail(
      { template: 'passkey_added' },
      { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
    );
    expect(subject).toBe('A passkey was added to your account');
    expect(text.replace(/\s+/g, ' ')).toContain(
      'tell the administrator of this service at once'
    );
    expect(engineMailCarriesCode({ template: 'passkey_added' })).toBe(false);
    expect(
      isSwitchedOffByRealm('passkey_added', new Set(ENGINE_MAIL_NAMES))
    ).toBe(false);

    // Through an administrator's link nobody typed a password (#693).
    const linked = await renderEngineMail(
      { template: 'passkey_added', by: 'link' },
      { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
    );
    const said = linked.text.replace(/\s+/g, ' ');
    expect(linked.subject).toBe(subject);
    expect(said).toContain(
      'through a one-time link that an administrator of this service made'
    );
    expect(said).not.toContain('password');
  });

  it.each([
    [
      'upstream_linked',
      'An account was linked to your account',
      'An account at Example Corp',
    ],
    [
      'upstream_unlinked',
      'An account was unlinked from your account',
      'The Example Corp account linked',
    ],
  ] as const)(
    'sends the upstream account notice %s, with no link and no switch (#670)',
    async (template, subject, says) => {
      const rendered = await renderEngineMail(
        { template, providerName: 'Example Corp' },
        { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
      );
      expect(rendered.subject).toBe(subject);
      expect(rendered.text.replace(/\s+/g, ' ')).toContain(says);
      expect(
        engineMailCarriesCode({ template, providerName: 'Example Corp' })
      ).toBe(false);
      expect(isSwitchedOffByRealm(template, new Set(ENGINE_MAIL_NAMES))).toBe(
        false
      );
    }
  );

  it('names the account at the provider in the linked notice, when there is one', async () => {
    const rendered = await renderEngineMail(
      {
        template: 'upstream_linked',
        providerName: 'Example Corp',
        account: 'a…@example.com',
      },
      { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
    );
    expect(rendered.text.replace(/\s+/g, ' ')).toContain(
      'An account at Example Corp (a…@example.com) was just linked'
    );
  });

  it.each(['', ' ', 'x'.repeat(255), 'a…@example.com\nBcc: b@example.com'])(
    'refuses a linked notice whose account %j is not one line of display text',
    async (account) => {
      await expect(
        renderEngineMail(
          {
            template: 'upstream_linked',
            providerName: 'Example Corp',
            account,
          },
          { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
        )
      ).rejects.toThrow(/account at a provider/);
    }
  );

  it.each([
    [
      'wallet_linked',
      'A wallet was linked to your account',
      'also signs in to this account',
    ],
    [
      'wallet_unlinked',
      'A wallet was removed from your account',
      'no longer signs in',
    ],
  ] as const)(
    'sends the wallet notice %s, with no link and no switch (#1507)',
    async (template, subject, says) => {
      const rendered = await renderEngineMail(
        { template },
        { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
      );
      expect(rendered.subject).toBe(subject);
      expect(rendered.text.replace(/\s+/g, ' ')).toContain(says);
      expect(engineMailCarriesCode({ template })).toBe(false);
      expect(isSwitchedOffByRealm(template, new Set(ENGINE_MAIL_NAMES))).toBe(
        false
      );
    }
  );

  it.each(['', ' ', 'x'.repeat(65), 'Corp\nInc'])(
    'refuses an upstream notice whose provider name %j is not one line of display text',
    async (providerName) => {
      await expect(
        renderEngineMail(
          { template: 'upstream_linked', providerName },
          { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
        )
      ).rejects.toThrow(/provider name/);
    }
  );

  it.each([
    [
      'passkey_removed',
      'A passkey was removed from your account',
      'no longer signs in',
    ],
    [
      'totp_removed',
      'The authenticator app was removed from your account',
      'no longer asks for a code',
    ],
  ] as const)(
    'sends the removal notice %s, with no link and no switch (#844)',
    async (template, subject, says) => {
      const rendered = await renderEngineMail(
        { template },
        { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
      );
      expect(rendered.subject).toBe(subject);
      expect(rendered.text.replace(/\s+/g, ' ')).toContain(says);
      expect(rendered.text).toContain('Forgot password');
      expect(engineMailCarriesCode({ template })).toBe(false);
      expect(isSwitchedOffByRealm(template, new Set(ENGINE_MAIL_NAMES))).toBe(
        false
      );
    }
  );

  it.each([
    [
      'totp_added',
      'An authenticator app was added to your account',
      'who can remove the authenticator app',
    ],
    [
      'second_factor_disabled',
      'Your authenticator app was turned off',
      'the sign-in then asks you to set up',
    ],
    [
      'second_factor_failed',
      'A wrong code was entered after your password',
      'at most once a day',
    ],
  ] as const)(
    'sends the TOTP notice %s, with no link and no switch (#653)',
    async (template, subject, says) => {
      const rendered = await renderEngineMail(
        { template },
        { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
      );
      expect(rendered.subject).toBe(subject);
      expect(rendered.text.replace(/\s+/g, ' ')).toContain(says);
      expect(engineMailCarriesCode({ template })).toBe(false);
      expect(isSwitchedOffByRealm(template, new Set(ENGINE_MAIL_NAMES))).toBe(
        false
      );
    }
  );

  it.each([
    [9, '9 of your codes are left'],
    [1, '1 of your codes is left'],
    [0, 'It was the last unused code of your set'],
  ])('says how many recovery codes are left: %i', async (unusedCodes, says) => {
    const { subject, text } = await renderEngineMail(
      { template: 'recovery_code_used', unusedCodes },
      { baseUrl: BASE_URL, brand: DEFAULT_MAIL_BRAND }
    );
    expect(subject).toBe('A recovery code was used to sign in');
    expect(text.replace(/\s+/g, ' ')).toContain(says);
  });

  it('lets a realm switch off three templates of the registry and no other (#693)', () => {
    const everything = new Set<string>(ENGINE_MAIL_NAMES);

    expect(
      ENGINE_MAIL_NAMES.filter((name) => isSwitchedOffByRealm(name, everything))
    ).toEqual(['new_device', 'new_agent_grant', 'recovery_codes_failed']);
    expect(
      ENGINE_MAIL_NAMES.filter((name) => isSwitchedOffByRealm(name, new Set()))
    ).toEqual([]);
  });

  it.each([
    [
      'a recovery code of 6 digits',
      {
        template: 'code',
        purpose: 'recovery',
        code: '123456',
        expiresInSeconds: 600,
      },
    ],
    [
      'a confirmation code of 8 digits',
      {
        template: 'code',
        purpose: 'confirm_sign_in',
        code: '12345678',
        expiresInSeconds: 600,
      },
    ],
    [
      'a code that is not digits',
      {
        template: 'code',
        purpose: 'verify_account',
        code: '12345a',
        expiresInSeconds: 600,
      },
    ],
    [
      'a code that lives past 10 minutes',
      {
        template: 'code',
        purpose: 'recovery',
        code: '12345678',
        expiresInSeconds: 601,
      },
    ],
    [
      'a pass out of shape',
      {
        template: 'password_disabled',
        pass: 'short',
        passExpiresInSeconds: 60,
      },
    ],
    [
      'a pass that lives past 24 hours',
      {
        template: 'send_ceiling',
        flow: 'reset',
        pass: PASS,
        passExpiresInSeconds: 86_401,
      },
    ],
    [
      'a pass for no flow',
      {
        template: 'send_ceiling',
        flow: 'login',
        pass: PASS,
        passExpiresInSeconds: 60,
      },
    ],
    [
      'a count of unused recovery codes past a set',
      { template: 'recovery_code_used', unusedCodes: 11 },
    ],
    [
      'a count of unused recovery codes that is no count',
      { template: 'recovery_code_used', unusedCodes: 1.5 },
    ],
    [
      'an address confirmation code of 6 digits',
      {
        template: 'code',
        purpose: 'confirm_address',
        code: '123456',
        expiresInSeconds: 600,
      },
    ],
    [
      'an address change that mails its owner a code',
      {
        template: 'account_exists',
        attempt: 'address_change',
        code: '12345678',
      },
    ],
    [
      'an address change that names a lifetime',
      {
        template: 'account_exists',
        attempt: 'address_change',
        expiresInSeconds: 600,
      },
    ],
    [
      'an attempt it does not know',
      { template: 'account_exists', attempt: 'merge' },
    ],
    [
      'an address it does not know',
      { template: 'address_changed', use: 'phone' },
    ],
    ['an unknown template', { template: 'welcome' }],
  ])('refuses %s', async (_label, mail) => {
    await expect(
      renderEngineMail(mail as EngineMail, {
        baseUrl: BASE_URL,
        brand: DEFAULT_MAIL_BRAND,
      })
    ).rejects.toBeInstanceOf(EngineMailError);
  });

  it.each([
    'https://auth.acme.example/',
    'https://auth.acme.example?x=1',
    'https://auth.acme.example#x',
    'https://user:pw@auth.acme.example',
    'javascript:alert(1)',
    '/relative',
  ])('refuses the base URL %s', async (baseUrl) => {
    await expect(
      renderEngineMail(
        { template: 'password_changed' },
        { baseUrl, brand: DEFAULT_MAIL_BRAND }
      )
    ).rejects.toBeInstanceOf(EngineMailError);
  });
});
