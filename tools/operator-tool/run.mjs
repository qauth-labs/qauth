/**
 * The Nx executor of the operator tools: the targets that take values from the
 * command line, such as a realm's name or a client's id.
 *
 * `nx:run-commands` joins a target's command and its arguments into one line
 * for a shell, which reads the arguments a second time. This executor starts
 * the script with an argument list and no shell, so a value reaches the script
 * as Nx received it, whatever characters it holds.
 *
 * Nx stores what a task prints in a file of its cache. The script is told so in
 * `QAUTH_OUTPUT_IS_STORED`: one that makes a secret writes it elsewhere.
 */
import { spawn } from 'node:child_process';
import { createRequire } from 'node:module';
import { join } from 'node:path';

/**
 * @param {{ script: string, cwd: string, tsconfig?: string, __unparsed__?: string[] }} options
 * @param {{ root: string }} context
 * @returns {Promise<{ success: boolean }>}
 */
export default async function run(options, context) {
  const cwd = join(context.root, options.cwd);
  const args = [options.script, ...(options.__unparsed__ ?? [])];

  if (options.script.endsWith('.ts')) {
    if (options.tsconfig !== undefined)
      args.unshift('--tsconfig', options.tsconfig);
    args.unshift(createRequire(join(cwd, 'package.json')).resolve('tsx/cli'));
  }

  const child = spawn(process.execPath, args, {
    cwd,
    env: { ...process.env, QAUTH_OUTPUT_IS_STORED: 'true' },
    stdio: 'inherit',
    shell: false,
  });
  const code = await new Promise((resolve, reject) => {
    child.once('error', reject);
    child.once('exit', resolve);
  });
  return { success: code === 0 };
}
