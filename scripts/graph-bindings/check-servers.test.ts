/**
 * The check servers a browser replay runs on (apps/<app>/checks/serve.mts): its engine keeps its
 * connections between walks, and Node closes an idle one after some seconds, so a request sent at that
 * moment is lost and a walk fails with nothing wrong in the code.
 */
import { globSync, readFileSync } from 'node:fs';
import { join } from 'node:path';

import { expect, it } from 'vitest';

const ROOT = join(import.meta.dirname, '../..');

it.each(globSync('apps/*/checks/serve.mts', { cwd: ROOT }).sort())(
  '%s keeps the connections of every server open between walks',
  (file) => {
    const text = readFileSync(join(ROOT, file), 'utf8');
    const listening = [...text.matchAll(/^(\w+)\.listen\(/gm)].map(
      ([, server]) => server
    );
    const kept =
      /for \(const server of \[([^\]]+)\]\)\s+server\.keepAliveTimeout = IDLE_LIMIT;/
        .exec(text)?.[1]
        ?.split(',')
        .map((server) => server.trim());

    expect(listening).not.toEqual([]);
    expect(kept?.sort()).toEqual(listening.sort());
  }
);
