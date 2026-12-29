import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import {
  DEFAULT_DISPLAY_NAME_FIELD,
  type ProfileField,
} from '@qauth-labs/shared-user-profile';
import { expect } from 'vitest';

import {
  type Conversion,
  convertKeycloakRealm,
} from '../commands/migrate/keycloak/convert';
import { readKeycloakExport } from '../commands/migrate/keycloak/read-export';
import type { ReportLine } from '../commands/migrate/keycloak/report';
import type { UserOptions } from '../commands/migrate/keycloak/users';

/** Convert the realm `acme` with `members`, as a file of a full export (#1337). */
export async function convertRealm(
  members: Record<string, unknown>,
  options?: UserOptions
): Promise<Conversion> {
  const path = join(mkdtempSync(join(tmpdir(), 'qauth-convert-')), 'acme.json');
  writeFileSync(
    path,
    JSON.stringify({ realm: 'acme', keycloakVersion: '26.8.2', ...members })
  );
  return convertKeycloakRealm(await readKeycloakExport(path, 'acme'), options);
}

/** The realm's line for `element`. */
export const realmLine = (
  { report }: Conversion,
  element: string
): ReportLine | undefined =>
  report.realm.find((line) => line.element === element);

/** The line of the client `clientId` for `element`. */
export const clientLine = (
  { report }: Conversion,
  clientId: string,
  element: string
): ReportLine | undefined =>
  report.clients
    .find((client) => client.client_id === clientId)
    ?.lines.find((line) => line.element === element);

/** The profile fields a conversion adds for its mappers: all but the first, the display name (#1094). */
export function mappedFieldsOf({ file }: Conversion): readonly ProfileField[] {
  const [first, ...rest] = file.policies?.userProfile?.fields ?? [];
  expect(first).toEqual(DEFAULT_DISPLAY_NAME_FIELD);
  return rest;
}
