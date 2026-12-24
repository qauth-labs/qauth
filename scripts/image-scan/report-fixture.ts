/**
 * Grype's JSON report on an image, as version 0.124 prints it, for the tests
 * of this directory: only the members the scan reads, and an image of two base
 * layers and one of its own.
 */

export const BASE_LAYER = `sha256:${'b'.repeat(64)}`;
export const ADDED_LAYER = `sha256:${'a'.repeat(64)}`;
export const IMAGE_DIGEST = `sha256:${'d'.repeat(64)}`;

const FIRST_LAYER = `sha256:${'0'.repeat(64)}`;

/** The history of an image built on `node:26-alpine`, itself built on Alpine. */
export const HISTORY = [
  { created_by: 'ADD alpine-minirootfs-3.25.1-x86_64.tar.gz / # buildkit' },
  { created_by: 'CMD ["/bin/sh"]', empty_layer: true },
  { created_by: 'RUN /bin/sh -c addgroup -g 1000 node # buildkit' },
  { created_by: 'ENTRYPOINT ["docker-entrypoint.sh"]', empty_layer: true },
  { created_by: 'CMD ["node"]', empty_layer: true },
  { created_by: 'COPY /deploy ./ # buildkit' },
  { created_by: 'USER nodejs', empty_layer: true },
  { created_by: 'CMD ["node" "server/index.mjs"]', empty_layer: true },
];

interface FindingOptions {
  id?: string;
  severity?: string | undefined;
  related?: string[];
  state?: string;
  fixedIn?: string[];
  name?: string;
  layers?: string[];
}

/** One match; a package the image adds, with a fix, unless the options say otherwise. */
export function finding(options: FindingOptions = {}) {
  const { id = 'GHSA-aaaa-bbbb-cccc', related = [], state = 'fixed', name = 'example' } = options;
  const { fixedIn = state === 'fixed' ? ['2.0.0'] : [], layers = [ADDED_LAYER] } = options;
  return {
    vulnerability: {
      id,
      dataSource: `https://example.test/${id}`,
      severity: 'severity' in options ? options.severity : 'High',
      fix: { versions: fixedIn, state },
    },
    relatedVulnerabilities: related.map((severity) => ({ id: 'CVE-2026-00001', severity })),
    artifact: {
      name,
      version: '1.0.0',
      locations: layers.map((layerID) => ({
        path: `/app/node_modules/${name}/package.json`,
        layerID,
      })),
    },
  };
}

/** The report on an image with these findings, as Grype prints it. */
export function report(...findings: ReturnType<typeof finding>[]): string {
  return reportIgnoring([], ...findings);
}

/** The same, with findings that an ignore rule took out of the list. */
export function reportIgnoring(
  ignored: ReturnType<typeof finding>[],
  ...findings: ReturnType<typeof finding>[]
): string {
  return JSON.stringify({
    matches: findings,
    ...(ignored.length > 0 && { ignoredMatches: ignored }),
    source: {
      type: 'image',
      target: {
        userInput: 'ghcr.io/qauth-labs/qauth/auth-server:0.4.0',
        manifestDigest: IMAGE_DIGEST,
        layers: [FIRST_LAYER, BASE_LAYER, ADDED_LAYER].map((digest) => ({ digest })),
        config: Buffer.from(JSON.stringify({ history: HISTORY })).toString('base64'),
      },
    },
  });
}
