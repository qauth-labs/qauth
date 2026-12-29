import { OPERATIONS } from '@qauth-labs/shared-interaction-client';
import * as contract from '@qauth-labs/shared-interaction-contract';
import {
  LANGUAGE_PICKER_FIELD,
  MESSAGE_KEYS,
  messageTags,
  SOURCE_CATALOG,
} from '@qauth-labs/ui/i18n';
import { describe, expect, it } from 'vitest';

import { stepShortName } from './components/ceremony-shell';
import {
  ADMIN_ENROLMENT_PAGE_PATH,
  ADMIN_ENROLMENT_START_PATH,
  ANSWER_TYPE_MEMBER,
  answerPath,
  cancelPath,
  CSRF_MEMBER,
  deviceDetailsPath,
  ERROR_PAGE_CODE,
  ERROR_PAGE_PARAMETER,
  FORM_ENCODING,
  INTERACTION_API_PREFIX,
  INTERACTION_ID_PATTERN,
  isTraceId,
  LOCALE_MEMBER,
  localePath,
  qrCodePath,
  RECOVERY_CODES_FILE_NAME,
  recoveryCodesPath,
  startPagePath,
  totpKeyPath,
  TRACE_ID_MAX_LENGTH,
  TRACE_ID_PATTERN,
} from './contract';
import { QAUTH_COOKIE_PREFIX } from './server/cookies';
import { UI_PREFIX } from './server/handler';
import { INTERACTION_ID } from './testing/render';

/**
 * The app writes out the few names of the Interaction API contract its
 * server needs (`contract.ts`), so its bundle does not carry the contract
 * library. These tests hold each one equal to the contract.
 */
describe('the ceremony app names the contract as it is', () => {
  it('serves the ceremony page path of the contract', () => {
    expect(contract.CEREMONY_PAGE_PREFIX.startsWith(UI_PREFIX)).toBe(true);
    expect(contract.ceremonyPagePath('a'.repeat(43))).toBe(
      `/ui/interaction/${'a'.repeat(43)}`
    );
    expect(startPagePath(INTERACTION_ID)).toBe(
      contract.ceremonyPagePath(INTERACTION_ID)
    );
  });

  it('reads an interaction id as the ceremony page path does', () => {
    for (const id of [INTERACTION_ID, 'a'.repeat(43), '-_'.repeat(21) + 'Z']) {
      expect(INTERACTION_ID_PATTERN.test(id), id).toBe(true);
      expect(() => contract.ceremonyPagePath(id)).not.toThrow();
    }
    for (const id of [
      'a'.repeat(42),
      'a'.repeat(44),
      `${'a'.repeat(42)}+`,
      `${'a'.repeat(42)}=`,
    ]) {
      expect(INTERACTION_ID_PATTERN.test(id), id).toBe(false);
      expect(() => contract.ceremonyPagePath(id)).toThrow();
    }
  });

  it('reads a trace id as the contract does', () => {
    const contractPattern = new RegExp(contract.TRACE_ID_PATTERN);
    for (let codePoint = 0; codePoint <= 0x2ff; codePoint += 1) {
      const character = String.fromCodePoint(codePoint);
      expect(
        TRACE_ID_PATTERN.test(character),
        `U+${codePoint.toString(16)}`
      ).toBe(contractPattern.test(character));
    }
    expect(TRACE_ID_MAX_LENGTH).toBe(contract.TRACE_ID_MAX_LENGTH);
    for (const value of [
      '7f3a9c1e-2b4d-4e6f-8a0b-1c2d3e4f5a6b',
      'x'.repeat(128),
      'x'.repeat(129),
      '',
      'a b',
      '<b>',
      'a"b',
      '~!#;=?',
      'é',
      42,
      undefined,
    ]) {
      expect(isTraceId(value), String(value)).toBe(contract.isTraceId(value));
    }
  });

  it('reads the error page’s codes and query members of the contract (#708)', () => {
    for (const code of Object.values(ERROR_PAGE_CODE)) {
      expect(Object.keys(contract.ERROR_PAGE_CODES), code).toContain(code);
    }
    for (const member of Object.values(ERROR_PAGE_PARAMETER)) {
      expect(Object.keys(contract.ERROR_PAGE_PARAMETERS), member).toContain(
        member
      );
    }
  });

  it('serves the admin enrolment page and posts to its start, as the contract names them', () => {
    expect(ADMIN_ENROLMENT_PAGE_PATH).toBe(contract.ADMIN_ENROLMENT_PAGE_PATH);
    expect(ADMIN_ENROLMENT_PAGE_PATH.startsWith(UI_PREFIX)).toBe(true);
    expect(ADMIN_ENROLMENT_START_PATH).toBe(
      contract.ADMIN_ENROLMENT_START_PATH
    );
    expect(ADMIN_ENROLMENT_START_PATH.startsWith(UI_PREFIX)).toBe(false);
  });

  it('refuses the contract’s flow cookie', () => {
    expect(contract.FLOW_COOKIE_NAME.startsWith(QAUTH_COOKIE_PREFIX)).toBe(
      true
    );
  });

  it('reads the step names of the contract', () => {
    expect(stepShortName(contract.stepUrn('identifier'))).toBe('identifier');
    expect(stepShortName(contract.stepUrn('password'))).toBe('password');
    expect(stepShortName('urn:qauth:ia:identifier:v1-rc.1')).toBe('unknown');
    expect(stepShortName('something else')).toBe('unknown');
  });

  it('posts answers, cancels and language choices where the contract serves them, as it takes them', () => {
    expect(INTERACTION_API_PREFIX).toBe(contract.INTERACTION_API_PREFIX);
    const fill = (path: string) =>
      path.replace('{interactionId}', INTERACTION_ID);
    expect(OPERATIONS['interactions.answer'].method).toBe('POST');
    expect(answerPath(INTERACTION_ID)).toBe(
      fill(OPERATIONS['interactions.answer'].path)
    );
    expect(OPERATIONS['interactions.cancel'].method).toBe('POST');
    expect(cancelPath(INTERACTION_ID)).toBe(
      fill(OPERATIONS['interactions.cancel'].path)
    );
    expect(OPERATIONS['interactions.locale.set'].method).toBe('POST');
    expect(localePath(INTERACTION_ID)).toBe(
      fill(OPERATIONS['interactions.locale.set'].path)
    );
    expect(OPERATIONS['interactions.recoveryCodes.get'].method).toBe('GET');
    expect(recoveryCodesPath(INTERACTION_ID)).toBe(
      fill(OPERATIONS['interactions.recoveryCodes.get'].path)
    );
    expect(recoveryCodesPath(INTERACTION_ID)).toBe(
      contract.recoveryCodesPath(INTERACTION_ID)
    );
    expect(RECOVERY_CODES_FILE_NAME).toBe(contract.RECOVERY_CODES_FILE_NAME);
    expect(OPERATIONS['interactions.qrCode.get'].method).toBe('GET');
    expect(qrCodePath(INTERACTION_ID)).toBe(
      fill(OPERATIONS['interactions.qrCode.get'].path)
    );
    expect(qrCodePath(INTERACTION_ID)).toBe(
      contract.qrCodePath(INTERACTION_ID)
    );
    expect(OPERATIONS['interactions.totpKey.get'].method).toBe('GET');
    expect(totpKeyPath(INTERACTION_ID)).toBe(
      fill(OPERATIONS['interactions.totpKey.get'].path)
    );
    expect(totpKeyPath(INTERACTION_ID)).toBe(
      contract.totpKeyPath(INTERACTION_ID)
    );
    expect(OPERATIONS['interactions.deviceDetails.get'].method).toBe('GET');
    expect(deviceDetailsPath(INTERACTION_ID)).toBe(
      fill(OPERATIONS['interactions.deviceDetails.get'].path)
    );
    expect(deviceDetailsPath(INTERACTION_ID)).toBe(
      contract.deviceDetailsPath(INTERACTION_ID)
    );

    const document = contract.INTERACTION_OPENAPI as unknown as {
      paths: Record<
        string,
        { post?: { requestBody?: { content?: Record<string, unknown> } } }
      >;
      components: {
        schemas: Record<
          string,
          { properties?: Record<string, { $ref?: string }> }
        >;
      };
    };
    for (const path of [
      answerPath('{interactionId}'),
      cancelPath('{interactionId}'),
      localePath('{interactionId}'),
    ]) {
      const content = document.paths[path]?.post?.requestBody?.content ?? {};
      expect(Object.keys(content), path).toContain(FORM_ENCODING);
    }
    const csrfOf = (schema: string) =>
      document.components.schemas[schema]?.properties?.[CSRF_MEMBER]?.$ref;
    expect(csrfOf('Interaction')).toBe('#/components/schemas/Csrf');
    expect(csrfOf('CancelRequest')).toBe('#/components/schemas/Csrf');
    expect(csrfOf('LocaleRequest')).toBe('#/components/schemas/Csrf');
    // The picker of libs/ui posts the language in the member the contract reads.
    expect(
      document.components.schemas['LocaleRequest']?.properties
    ).toHaveProperty(LOCALE_MEMBER);
    expect(LANGUAGE_PICKER_FIELD).toBe(LOCALE_MEMBER);
    expect(Object.keys(document.components.schemas)).toContain('AnswerRequest');
    expect(ANSWER_TYPE_MEMBER).toBe('type');
  });

  it('carries every tag of a message a realm may override, and no other (#1599)', () => {
    // What a person judges another party by is never overridden (the `localization` policy); the
    // account console's messages travel by the account contract, whose list is the same one.
    const overridable = MESSAGE_KEYS.filter(
      (key) =>
        /^(?:ceremony|account|ui)\./.test(key) &&
        !/^ceremony\.(?:consent|logout|approval|device\.confirm)\./.test(key) &&
        !/^account\.connected-apps\.(?:unverified|how|shared-hosting|declared-name|client-id|new-client)/.test(
          key
        )
    );
    const tags = new Set(
      overridable.flatMap((key) => [
        ...messageTags(SOURCE_CATALOG[key].message),
      ])
    );
    expect([...tags].sort()).toEqual([...contract.MESSAGE_TAGS].sort());
    const text = new RegExp(contract.MESSAGE_TEXT_PATTERN, 'u');
    for (const key of overridable) {
      const { message } = SOURCE_CATALOG[key];
      // Two of QAuth's texts name the characters < and > themselves, which a realm's cannot hold.
      if (!/^(?:[^<>]|<\/?[a-z]+>)*$/.test(message)) continue;
      expect(text.test(message), key).toBe(true);
    }
  });
});
