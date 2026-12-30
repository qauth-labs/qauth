# @qauth-labs/shared-user-profile

A realm's user profile schema (ADR-020 fork E, issue #697): the fields an account has beyond its
identifiers, each with its type, its validators, whether it is required and who may edit it, the
person (`user`) or an admin (`admin`). Plain TypeScript with no dependency, so the auth server,
the ceremony app, the account console and the admin console check a value with the same function.

The realm keeps the schema as the realm policy `userProfile.fields`
(`@qauth-labs/server-realm-policy`), so the realm file carries it. The values are `user_attributes`
rows under the field's name, written unverified, whose `source` says who last edited the value:
`self_reported` for the person, `admin_reported` for an admin. A value `db:import-users` brought from
another provider is `imported` until somebody edits it here.

| Module            | What                                                                                                    |
| ----------------- | ------------------------------------------------------------------------------------------------------- |
| `lib/schema.ts`   | The field, its types and validators, the limits, the sources and the claims no field may be named after |
| `lib/problems.ts` | `profileSchemaProblems`: every rule a schema meets, with a code and a message for each problem          |
| `lib/validate.ts` | `validateProfileChange`, the one check of a change of values; `profileValueOf`, a field's stored value  |

```ts
import { validateProfileChange } from '@qauth-labs/shared-user-profile';

const { values, errors } = validateProfileChange(
  fields,
  { department: 'research' },
  'admin'
);
// errors: [{ field: 'department', reason: 'read_only' }] when the person edits it
```

A field is refused a value that is not one line of plain text, and each validator adds its rule:
`length` (characters), `email`, `url` (`http` or `https`), `dateRange` (full dates) and `options`
(a `choice` field's values). No validator takes a regular expression: a pattern an admin writes
would run on the server against every value a person sends. A field may not be named after a claim
the server sets itself (`sub`, `email`, `email_verified` and the others of ADR-020 fork E), in any
spelling.

```bash
pnpm nx test shared-user-profile
```
