import type { TestProject } from 'vitest/node';

import { imagesFromEnv, onCi, suitesOfShard } from './config';
import { runCommand, WORKSPACE_ROOT } from './helpers/compose';

/**
 * Before any suite: check that Docker and Compose are there, and build the
 * three images from the checkout unless the environment names them. Each suite
 * then starts its own deployment from them.
 *
 * Without Docker the suites skip on a developer's machine and fail on CI, as
 * the integration suites do (`requireDockerOrSkip`), so this job cannot pass
 * having run nothing.
 */
export default async function setup(project: TestProject): Promise<void> {
  const { build: buildImages, ...images } = imagesFromEnv(process.env);
  const context = { images };

  // A shard that takes no suite needs no Docker and no image.
  if (suitesOfShard(process.env['QAUTH_INTEGRATION_SHARD']).length === 0) {
    project.provide('distributedE2e', {
      ...context,
      skip: 'this shard takes no suite',
    });
    return;
  }

  const compose = await runCommand('docker', ['compose', 'version', '--short']);
  const daemon = await runCommand('docker', [
    'info',
    '--format',
    '{{.ServerVersion}}',
  ]);
  if (compose.code !== 0 || daemon.code !== 0) {
    const reason = `Docker with Compose is required: ${compose.stderr.trim() || daemon.stderr.trim()}`;
    if (onCi(process.env)) throw new Error(reason);
    console.warn(`distributed-e2e: skipping every suite. ${reason}`);
    project.provide('distributedE2e', { ...context, skip: reason });
    return;
  }

  if (buildImages) {
    for (const [dockerfile, tag] of [
      ['apps/auth-server/Dockerfile', images.authServer],
      ['apps/ceremony-app/Dockerfile', images.ceremonyApp],
      ['apps/migration-runner/Dockerfile', images.migrationRunner],
    ] as const) {
      console.info(`distributed-e2e: building ${tag} from ${dockerfile}`);
      const build = await runCommand(
        'docker',
        ['build', '--file', dockerfile, '--tag', tag, '.'],
        {
          cwd: WORKSPACE_ROOT,
          timeoutMs: 30 * 60_000,
          env: { DOCKER_BUILDKIT: '1' },
        }
      );
      if (build.code !== 0) {
        throw new Error(
          `docker build of ${dockerfile} failed (${build.code}):\n${build.stderr.slice(-8_000)}`
        );
      }
    }
  }

  project.provide('distributedE2e', { ...context, skip: null });
}
