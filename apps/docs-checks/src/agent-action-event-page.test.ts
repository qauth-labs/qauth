import { createHash } from 'node:crypto';
import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import {
  agentActionClaimsSchema,
  agentActionSchema,
  QAUTH_AGENT_ACTION,
} from '@qauth-labs/shared-events';
import { describe, expect, it } from 'vitest';

import { REPO_ROOT } from './workspace';

/** The page is written by hand: this holds it to the schema of `@qauth-labs/shared-events` (#1658). */
const page = readFileSync(
  join(
    REPO_ROOT,
    'apps/docs-site/src/content/docs/reference/agent-action-event.md'
  ),
  'utf8'
);

/** The code blocks of one language, in the order of the page. */
const blocks = (language: string): string[] =>
  Array.from(
    page.matchAll(new RegExp(`^\`\`\`${language}\\n(.*?)\\n\`\`\`$`, 'gms')),
    ([, code]) => code ?? ''
  );

/** The first two cells of each row under "The members": the member, and whether it is required. */
const rows = Array.from(
  (/^## The members\n(.*?)^## /ms.exec(page)?.[1] ?? '').matchAll(
    /^\| `(\w+)` +\| (yes|no) +\|/gm
  ),
  ([, member, required]) => [member, required]
);

describe('the page of the agent action event (#1658)', () => {
  it('lists each member of the schema, in its order, and says which are required', () => {
    expect(rows).toEqual(
      Object.entries(agentActionSchema.shape).map(([member, schema]) => [
        member,
        schema.safeParse(undefined).success ? 'no' : 'yes',
      ])
    );
  });

  it('names the type, and shows claims the schema takes', () => {
    expect(blocks('text')[0]).toBe(QAUTH_AGENT_ACTION);
    const claims = JSON.parse(blocks('json')[0] ?? '');
    expect(agentActionClaimsSchema.safeParse(claims).error).toBeUndefined();
  });

  it('shows the digest its own steps give', () => {
    const [, canonical, digest] = blocks('text');
    expect(JSON.parse(canonical ?? '')).toEqual(
      JSON.parse(blocks('json')[1] ?? '')
    );
    expect(digest).toBe(
      `sha-256:${createHash('sha256')
        .update(canonical ?? '', 'utf8')
        .digest('base64url')}`
    );
    expect(blocks('json')[0]).toContain(digest);
  });
});
