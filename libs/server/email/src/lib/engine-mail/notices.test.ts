import { NOTICES_POLICY_GROUP } from '@qauth-labs/server-realm-policy';
import {
  NOT_IN_SECURITY_LOG,
  NOTICE_NAMES,
  type NoticeName,
  NOTICES,
  SECURITY_LOG_KINDS,
  type SecurityLogKind,
} from '@qauth-labs/shared-account-contract';
import { describe, expect, it } from 'vitest';

import {
  linksToSecurityLog,
  MAILS_THAT_ARE_NO_NOTICE,
  noticeOf,
  noticesSwitchedOff,
  SECURITY_NOTICES,
  type SecurityNotice,
} from './notices';
import {
  ENGINE_MAIL_NAMES,
  ENGINE_MAIL_TEMPLATES,
  type EngineMail,
  type EngineMailName,
} from './registry';

const NOTICE_ENTRIES = Object.entries(SECURITY_NOTICES) as [
  NoticeName,
  SecurityNotice,
][];

/**
 * The security log's kind of a notice that is no kind of its own: a new agent
 * grant (#1688) is the entry of its consent, marked `newAgentGrant`.
 */
const KIND_OF: Partial<Record<NoticeName, string>> = {
  new_agent_grant: 'consent_granted',
};

const templateOf = (mail: string) => mail.split(':')[0] as EngineMailName;

describe('the security notices (#693)', () => {
  it('names every notice of the account API’s contract', () => {
    expect(Object.keys(SECURITY_NOTICES)).toEqual(NOTICE_NAMES);
  });

  it('places every template of the registry once: in a notice, or among the mails that are none', () => {
    const mails = [
      ...NOTICE_ENTRIES.flatMap(([, notice]) => notice.mails),
      ...MAILS_THAT_ARE_NO_NOTICE,
    ];

    expect(new Set(mails).size).toBe(mails.length);
    expect(new Set(mails.map(templateOf))).toEqual(new Set(ENGINE_MAIL_NAMES));
  });

  it('is raised by the events the person’s security log is built from', () => {
    const kinds = SECURITY_LOG_KINDS as Readonly<
      Record<string, SecurityLogKind>
    >;

    for (const [name, notice] of NOTICE_ENTRIES) {
      if (name === 'account_deleted') {
        // The account and its log are gone.
        expect(
          notice.events.every((event) =>
            Object.hasOwn(NOT_IN_SECURITY_LOG, event)
          )
        ).toBe(true);
        continue;
      }
      expect(new Set(notice.events), name).toEqual(
        new Set(
          kinds[KIND_OF[name] ?? name]?.sources.map((source) => source.event)
        )
      );
    }
  });

  it('gives a realm a policy for each notice the contract does not call mandatory, and no other', () => {
    for (const [name, notice] of NOTICE_ENTRIES) {
      expect(notice.policy === null, name).toBe(NOTICES[name].mandatory);
      for (const mail of notice.mails) {
        expect(
          ENGINE_MAIL_TEMPLATES[templateOf(mail)].realmMaySwitchOff,
          mail
        ).toBe(!NOTICES[name].mandatory);
      }
    }
    expect(
      NOTICE_ENTRIES.flatMap(([, { policy }]) =>
        policy === null ? [] : [policy]
      )
    ).toEqual(Object.keys(NOTICES_POLICY_GROUP));
    for (const mail of MAILS_THAT_ARE_NO_NOTICE) {
      expect(ENGINE_MAIL_TEMPLATES[mail].realmMaySwitchOff, mail).toBe(false);
    }
  });

  it('names a template a realm may switch off as its notice, which the sender looks it up by', () => {
    for (const [name, notice] of NOTICE_ENTRIES) {
      if (notice.policy !== null) expect(notice.mails).toEqual([name]);
    }
  });

  it('reads the notices a realm switched off from its policies', () => {
    expect(
      noticesSwitchedOff({
        newDevice: true,
        newAgentGrant: true,
        recoveryCodesFailed: true,
      })
    ).toEqual(new Set());
    expect(
      noticesSwitchedOff({
        newDevice: false,
        newAgentGrant: true,
        recoveryCodesFailed: true,
      })
    ).toEqual(new Set(['new_device']));
    expect(
      noticesSwitchedOff({
        newDevice: false,
        newAgentGrant: false,
        recoveryCodesFailed: false,
      })
    ).toEqual(
      new Set(['new_device', 'new_agent_grant', 'recovery_codes_failed'])
    );
  });

  it.each([
    [{ template: 'password_changed' }, 'password_changed'],
    [{ template: 'new_device' }, 'new_device'],
    [
      {
        template: 'new_agent_grant',
        agent: {},
        approvedAt: '2027-01-01T02:05:09Z',
        remembered: true,
      },
      'new_agent_grant',
    ],
    [{ template: 'second_factor_disabled' }, 'credential_disabled'],
    [
      { template: 'admin_account_change', change: 'link_copied' },
      'setup_link_issued',
    ],
    [
      { template: 'admin_account_change', change: 'wallet_unlinked' },
      'account_unlinked',
    ],
    [{ template: 'account_exists' }, null],
    [{ template: 'resource_server_reviewed', outcome: 'approved' }, null],
  ] as const satisfies readonly (readonly [EngineMail, NoticeName | null])[])(
    'tells which notice %j is',
    (mail, notice) => {
      expect(noticeOf(mail)).toBe(notice);
    }
  );

  it.each([
    [{ template: 'password_changed' }, true],
    [{ template: 'new_device' }, true],
    [
      {
        template: 'new_agent_grant',
        agent: {},
        approvedAt: '2027-01-01T02:05:09Z',
        remembered: true,
      },
      true,
    ],
    [{ template: 'address_changed', use: 'contact' }, true],
    // The old address no longer signs in.
    [{ template: 'address_changed', use: 'sign_in' }, false],
    [{ template: 'admin_account_change', change: 'identifier_changed' }, false],
    [{ template: 'account_deleted' }, false],
    [{ template: 'account_exists' }, false],
  ] as const satisfies readonly (readonly [EngineMail, boolean])[])(
    'links %j to the security log: %s',
    (mail, links) => {
      expect(linksToSecurityLog(mail)).toBe(links);
    }
  );

  it('says nothing of an account in the ceiling notice of a registration', () => {
    const pass = 'p'.repeat(43);
    const ceiling = {
      template: 'send_ceiling',
      pass,
      passExpiresInSeconds: 60,
    } as const;
    expect(linksToSecurityLog({ ...ceiling, flow: 'reset' })).toBe(true);
    expect(linksToSecurityLog({ ...ceiling, flow: 'register' })).toBe(false);
  });
});
