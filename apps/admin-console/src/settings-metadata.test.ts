import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { REALM_POLICY_SETTINGS } from '@qauth-labs/shared-admin-settings';
import { afterAll, assert, describe, expect, it } from 'vitest';

import {
  checkRenderedSettings,
  extractRenderedSettings,
  settingProblems,
} from './testing/settings-check';

/**
 * The settings check of the admin console (#678, ADR-020 §5 criteria 1 and
 * 2): a setting a screen renders has, in the settings metadata, a
 * one-sentence explanation and a docs.qauth.dev link, or the build fails.
 */
describe('the realm policy settings the admin console renders', () => {
  const extraction = extractRenderedSettings(
    [import.meta.dirname],
    join(import.meta.dirname, '../../..'),
    {
      glue: [
        'apps/admin-console/src/components/settings.tsx',
        // A client's fields (#701): not realm policy settings. Each has its explanation and docs
        // link by type, which clients.test.ts holds to the docs pattern.
        'apps/admin-console/src/components/clients.tsx',
      ],
    }
  );

  it('each have an explanation and a docs link in the metadata', () => {
    expect(checkRenderedSettings(extraction, REALM_POLICY_SETTINGS)).toEqual(
      []
    );
  });

  it('each have a literal path, so the check can read it', () => {
    expect(extraction.dynamic).toEqual([]);
  });

  it('each go through RealmSettingRow, whose metadata the check reads', () => {
    expect(extraction.bare).toEqual([]);
  });

  it('can be any of the metadata, which explains and links each one', () => {
    expect(REALM_POLICY_SETTINGS.settings.length).toBeGreaterThan(0);
    expect(REALM_POLICY_SETTINGS.settings.flatMap(settingProblems)).toEqual([]);
  });
});

describe('the settings check', () => {
  const directory = mkdtempSync(join(tmpdir(), 'settings-check-'));
  afterAll(() => rmSync(directory, { recursive: true, force: true }));

  function screens(files: Record<string, string>) {
    const root = join(directory, crypto.randomUUID());
    mkdirSync(join(root, 'routes'), { recursive: true });
    for (const [name, text] of Object.entries(files))
      writeFileSync(join(root, name), text);
    return { root, extraction: extractRenderedSettings([root], root) };
  }

  const [SETTING] = REALM_POLICY_SETTINGS.settings;
  assert.isDefined(SETTING);
  const METADATA = {
    settings: [
      {
        ...SETTING,
        path: 'password.minLength',
        summary: 'The fewest characters a new password may have.',
        docs: 'https://docs.qauth.dev/reference/realm-policies/#password',
      },
      { ...SETTING, path: 'mail.fromName', summary: '', docs: '' },
      {
        ...SETTING,
        path: 'accounts.allowSignUp',
        summary: 'Lets people sign up. Or not.',
        docs: 'https://example.com/signup',
      },
    ],
  };

  it('fails the build for a rendered setting with no explanation or docs link', () => {
    const { extraction } = screens({
      'routes/mail.tsx': `export function Mail() {
  return <RealmSettingRow path="mail.fromName" label={label} value={value} control={control} />;
}`,
    });
    expect(checkRenderedSettings(extraction, METADATA)).toEqual([
      'routes/mail.tsx:2: mail.fromName: the metadata gives it no one-sentence explanation',
      'routes/mail.tsx:2: mail.fromName: the metadata gives it no https://docs.qauth.dev/ link',
    ]);
  });

  it('fails it for an explanation of more than one sentence, and a link off docs.qauth.dev', () => {
    const { extraction } = screens({
      'routes/accounts.tsx': `const setting = realmPolicySetting('accounts.allowSignUp');`,
    });
    expect(checkRenderedSettings(extraction, METADATA)).toEqual([
      'routes/accounts.tsx:1: accounts.allowSignUp: the metadata gives it no one-sentence explanation',
      'routes/accounts.tsx:1: accounts.allowSignUp: the metadata gives it no https://docs.qauth.dev/ link',
    ]);
  });

  it('fails it for a setting the metadata lacks, and for one it cannot read', () => {
    const { extraction } = screens({
      'routes/password.tsx': `export function Password({ path }) {
  return (
    <>
      <RealmSettingRow path="password.maxLength" label="" value={1} control={control} />
      <RealmSettingRow path={path} label="" value={1} control={control} />
      <RealmSettingRow {...props} />
    </>
  );
}`,
    });
    expect(checkRenderedSettings(extraction, METADATA)).toEqual([
      'routes/password.tsx:4: password.maxLength is not a setting of the metadata',
      'routes/password.tsx:5: name the setting with a literal path, not {path}',
      'routes/password.tsx:6: name the setting with a literal path, not RealmSettingRow {...spread}',
    ]);
  });

  it('fails it for a spread beside a literal path, an aliased import, and a bare SettingRow', () => {
    const { extraction } = screens({
      'routes/mail.tsx': `import { SettingRow as Row } from '@qauth-labs/ui';
import { RealmSettingRow as Setting, realmPolicySetting as lookUp } from '../components/settings';
import * as settings from '../components/settings';
export function Mail(props) {
  return (
    <>
      <Setting path="mail.fromName" label="" value="" control={control} />
      <settings.RealmSettingRow path="password.minLength" {...props} />
      <Row setting={{ path: 'mail.fromName', summary: '', docs: '' }} label="" value="" />
      {lookUp('accounts.allowSignUp').summary}
    </>
  );
}`,
    });
    expect(checkRenderedSettings(extraction, METADATA)).toEqual([
      'routes/mail.tsx:7: mail.fromName: the metadata gives it no one-sentence explanation',
      'routes/mail.tsx:7: mail.fromName: the metadata gives it no https://docs.qauth.dev/ link',
      'routes/mail.tsx:10: accounts.allowSignUp: the metadata gives it no one-sentence explanation',
      'routes/mail.tsx:10: accounts.allowSignUp: the metadata gives it no https://docs.qauth.dev/ link',
      'routes/mail.tsx:8: name the setting with a literal path, not settings.RealmSettingRow {...spread}',
      'routes/mail.tsx:9: render a realm policy setting with RealmSettingRow, not Row',
    ]);
  });

  it('passes a setting the metadata explains and links, and leaves tests out', () => {
    const { extraction } = screens({
      'routes/password.tsx': `export const Row = () => (
  <RealmSettingRow path={'password.minLength'} label="" value={15} control={control} />
);`,
      'routes/password.test.tsx': `render(<RealmSettingRow path="mail.fromName" />);`,
    });
    expect(extraction.paths.map((use) => use.path)).toEqual([
      'password.minLength',
    ]);
    expect(checkRenderedSettings(extraction, METADATA)).toEqual([]);
  });
});
