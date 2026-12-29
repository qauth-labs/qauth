import type { AdminSchemas } from '@qauth-labs/admin';
import { Text } from '@qauth-labs/ui';
import { useTranslator } from '@qauth-labs/ui/i18n';
import type { ReactNode } from 'react';

import type { DescribedField } from './administration';
import { accountIdentifier, accountLabel } from './users';

/**
 * WHO A GROUP'S MEMBER IS, on the group's page: an account's name is free text, which two accounts
 * may share and an admin with less permission may set, so the picker, the list of members and the
 * review all show the sign-in identifier and the account id beside it.
 */

/** An account as the group's page names it. */
export interface GroupMember {
  readonly id: string;
  /** Its name, else its sign-in identifier, else its id. */
  readonly label: string;
  /** Its sign-in identifier, or `null` when it has none or could not be read. */
  readonly identifier: string | null;
}

/** The account `id` as the group's page names it; by its id alone when it could not be read. */
export function groupMemberOf(
  id: string,
  account: AdminSchemas.AdminUser | null
): GroupMember {
  return account === null
    ? { id, label: id, identifier: null }
    : {
        id,
        label: accountLabel(account),
        identifier: accountIdentifier(account),
      };
}

/** A member in one phrase, for a button's accessible name: no two members share it. */
export function memberPhrase({ id, label, identifier }: GroupMember): string {
  return [...new Set([label, identifier, id])]
    .filter((part) => part !== null)
    .join(', ');
}

/** What tells a member from another of the same name, under its name: its identifier and its id. */
export function MemberMarks({
  member,
}: {
  readonly member: GroupMember;
}): ReactNode {
  const marks = [member.identifier, member.id].filter(
    (mark): mark is string => mark !== null && mark !== member.label
  );
  return marks.map((mark) => (
    <Text key={mark} as="span" size="sm" tone="muted" className="break-all">
      <bdi>{mark}</bdi>
    </Text>
  ));
}

/** The review's rows of a member added (`add`) or taken out: its name, its identifier, its id. */
export function useMemberFields(): (
  member: GroupMember,
  add: boolean
) => DescribedField[] {
  const { t } = useTranslator();
  return ({ id, label, identifier }, add) => {
    const row = (
      path: string,
      name: string,
      value: string
    ): DescribedField => ({
      path,
      label: name,
      before: add ? null : value,
      after: add ? value : null,
      direction: add ? 'loosening' : 'tightening',
    });
    return [
      row('member', t('admin.groups.field.member'), label),
      ...(identifier === null
        ? []
        : [
            row(
              'identifier',
              t('admin.groups.field.member-identifier'),
              identifier
            ),
          ]),
      row('id', t('admin.groups.field.member-id'), id),
    ];
  };
}
