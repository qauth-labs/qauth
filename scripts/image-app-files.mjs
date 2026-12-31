/**
 * Runs inside an image, as the user who runs its program, and fails unless
 * that user can read every file of the program and change none (#1844,
 * ADR-019 Decision 8). A fault in the process could otherwise change the code
 * it runs.
 *
 * CI's smoke jobs run it in each of the six images, on the image's own Node:
 *
 *   docker run --rm -i --entrypoint node <image> --input-type=module - \
 *     < scripts/image-app-files.mjs
 *
 * It tries: a new file in every directory, and every file opened for writing.
 * Nothing is written to a file it can open, and a file it made is removed. The
 * owner is read too, because the owner of a file may give himself the right to
 * write it. Run it without `--read-only`: a read-only container refuses every
 * write, and would hide an owner that is wrong.
 *
 * Usage: node image-app-files.mjs [directory], `/app` unless named. Exit codes:
 * 0 all is well, 1 what is wrong is on stderr.
 */
import { closeSync, lstatSync, openSync, readdirSync, rmSync } from 'node:fs';
import { join } from 'node:path';

const root = process.argv[2] ?? '/app';
const user = process.getuid();
const problems = [];
let files = 0;

/** Whether this user may open `path` with `flags`. Only a missing permission is a no. */
function opens(path, flags) {
  try {
    closeSync(openSync(path, flags));
    return true;
  } catch (error) {
    if (error.code === 'EACCES' || error.code === 'EPERM') return false;
    throw error;
  }
}

function checkDirectory(directory) {
  const probe = join(directory, `.image-app-files-${process.pid}`);
  if (opens(probe, 'wx')) {
    rmSync(probe);
    problems.push(`${directory}: a file can be created in it`);
  }
  if (!opens(directory, 'r')) {
    problems.push(`${directory}: cannot be read`);
    return;
  }
  for (const name of readdirSync(directory)) check(join(directory, name));
}

function check(path) {
  const stat = lstatSync(path);
  // Whoever may write to its directory may replace a link, and nobody else.
  if (stat.isSymbolicLink()) return;
  if (stat.uid === user) problems.push(`${path}: belongs to this user`);
  if (stat.isDirectory()) {
    checkDirectory(path);
    return;
  }
  files += 1;
  if (!opens(path, 'r')) problems.push(`${path}: cannot be read`);
  if (opens(path, 'r+')) problems.push(`${path}: can be changed`);
}

if (user === 0) problems.push('the program runs as root');
check(root);
if (files === 0) problems.push(`${root}: holds no file`);

if (problems.length > 0) {
  console.error(problems.join('\n'));
  process.exitCode = 1;
} else {
  console.log(
    `uid ${user} can read the ${files} files of ${root}, and change none`
  );
}
