import { readFileSync } from 'node:fs';
import { join } from 'node:path';

import { describe, expect, it } from 'vitest';

import {
  ADMIN_SDK_PAGE,
  CONSOLES_PAGE,
  RESOURCE_GUARD_PAGE,
  WALKTHROUGH,
  WORKSPACE_ROOT,
} from './config';
import { blocksOf, stackCommandsOf, stepsOf } from './page-commands';

const page = (...lines: string[]): string => lines.join('\n');

describe('stepsOf', () => {
  it('reads each bash block of a section under its step, as written', () => {
    const steps = stepsOf(
      page(
        '## Before',
        '```bash',
        'not this',
        '```',
        '## The walkthrough',
        'Text.',
        '### 1. First',
        '```bash',
        'cat >> .env <<EOF',
        '# a comment, no heading',
        '',
        'A=1',
        'EOF',
        '```',
        'More text.',
        '```bash',
        'second',
        '```',
        '### 2. No command',
        '## After',
        '### 3. Not this',
        '```bash',
        'nor this',
        '```'
      ),
      'The walkthrough'
    );
    expect(steps).toEqual([
      {
        title: '1. First',
        commands: [
          'cat >> .env <<EOF\n# a comment, no heading\n\nA=1\nEOF',
          'second',
        ],
      },
      { title: '2. No command', commands: [] },
    ]);
  });

  it.each([
    ['no such section', ['## Other'], /no section "S"/],
    [
      'a block it would not run',
      ['## S', '### 1', '```sh', 'x', '```'],
      /marked "sh", not bash/,
    ],
    [
      'a block outside the steps',
      ['## S', '```bash', 'x', '```'],
      /before its steps/,
    ],
    [
      'a block that stays open',
      ['## S', '### 1', '```bash', 'x'],
      /not closed/,
    ],
  ])('refuses %s', (_name, lines, message) => {
    expect(() => stepsOf(page(...lines), 'S')).toThrow(message);
  });

  it('finds the six steps of the consoles page, the first five with commands', () => {
    const steps = stepsOf(
      readFileSync(join(WORKSPACE_ROOT, CONSOLES_PAGE), 'utf8'),
      WALKTHROUGH
    );
    expect(
      steps.map(({ title, commands }) => [title, commands.length])
    ).toEqual([
      ['1. Write the settings', 2],
      ['2. Start the stack', 1],
      ['3. Register the consoles', 1],
      ['4. Start the consoles', 1],
      ['5. Enrol the first admin', 1],
      ['6. Sign in', 0],
    ]);
  });
});

describe('blocksOf', () => {
  it('reads each code block with its language, its title and its text', () => {
    expect(
      blocksOf(
        page(
          'Text.',
          '```json title="a.json"',
          '{',
          '',
          '}',
          '```',
          '```sh',
          'docker compose up -d',
          '```'
        )
      )
    ).toEqual([
      { language: 'json', title: 'a.json', text: '{\n\n}' },
      { language: 'sh', title: undefined, text: 'docker compose up -d' },
    ]);
  });
});

describe('stackCommandsOf', () => {
  it.each([
    [RESOURCE_GUARD_PAGE, 'api-caller.json'],
    [ADMIN_SDK_PAGE, 'svc-drift-check.jwks.json'],
  ])('finds the one block of %s, which sends %s in', (path, file) => {
    const commands = stackCommandsOf(
      readFileSync(join(WORKSPACE_ROOT, path), 'utf8')
    );
    expect(commands).toHaveLength(1);
    expect(commands[0]).toContain(
      `docker compose exec -T auth-server sh -c 'cat > /tmp/${file}' < ${file}`
    );
  });

  it('takes no block that runs elsewhere', () => {
    expect(
      stackCommandsOf(page('```sh', 'npm install', '```', '```ts', 'x', '```'))
    ).toEqual([]);
  });
});
