/**
 * TEST SUPPORT: a realm's brand logos as the fake operator realm holds them
 * (#695), for the console's brand screen: `realms.brand.logos.list`, `.get`,
 * `.put` and `.delete`, in memory per realm and scheme. An upload names the
 * logo it replaces in `If-Match`, as the admin API's does: its SHA-256 quoted,
 * `"none"` for none, or `*`; without it the fake answers 428, naming another
 * 412. The fake checks the PNG signature alone (a body that is not a PNG is
 * 422, naming `/image`), reads the width and height from the `IHDR` and
 * stores the bytes as they came: it re-encodes nothing.
 *
 * Erasable TypeScript only, for Node's type stripping (`checks/serve.mts`).
 * Never shipped.
 */
import { createHash } from 'node:crypto';

/** A picture as the fakes store one, with its bytes: a brand logo's, or a client's (#1511). */
export interface FakePicture {
  readonly width: number;
  readonly height: number;
  readonly image: Buffer;
  readonly sha256: string;
  readonly updatedAt: string;
}

/** A stored brand logo. */
interface FakeLogo extends FakePicture {
  readonly scheme: 'light' | 'dark';
}

/** The largest upload the admin API takes: 256 KiB. */
const MAX_UPLOAD_BYTES = 256 * 1024;

const PNG_SIGNATURE = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
]);

const problem = (
  status: number,
  code: string,
  title: string,
  errors?: readonly { readonly pointer: string; readonly message: string }[]
): Response =>
  new Response(
    JSON.stringify({
      type: 'about:blank',
      title,
      status,
      code,
      traceId: 'fake-trace-0003',
      ...(errors === undefined ? {} : { errors }),
    }),
    { status, headers: { 'content-type': 'application/problem+json' } }
  );

const json = (
  status: number,
  body: unknown,
  headers: Record<string, string> = {}
): Response =>
  new Response(JSON.stringify(body), {
    status,
    headers: { 'content-type': 'application/json', ...headers },
  });

/** A stored logo as the admin API shows it: never its bytes. */
function representation(logo: FakeLogo): Record<string, unknown> {
  return {
    scheme: logo.scheme,
    mediaType: 'image/png',
    width: logo.width,
    height: logo.height,
    size: logo.image.length,
    sha256: logo.sha256,
    updatedAt: logo.updatedAt,
  };
}

/**
 * Take an upload as the admin API does, `stored` being the picture it would replace: the picture
 * to store, or the refusal. The brand logos and the clients' logos (`fake-clients.ts`) share it.
 */
export function takeUpload(
  stored: FakePicture | undefined,
  body: unknown,
  headers: Headers
): FakePicture | Response {
  const ifMatch = headers.get('if-match');
  if (ifMatch === null)
    return problem(428, 'precondition_required', 'Precondition Required');
  const current = `"${stored?.sha256 ?? 'none'}"`;
  if (ifMatch !== '*' && ifMatch !== current) {
    return problem(412, 'precondition_failed', 'Precondition Failed');
  }
  const image = (body as { image?: unknown } | null | undefined)?.image;
  if (typeof image !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(image)) {
    return problem(400, 'validation_error', 'Bad Request');
  }
  const bytes = Buffer.from(image, 'base64');
  if (bytes.length > MAX_UPLOAD_BYTES) {
    return problem(413, 'content_too_large', 'Content Too Large');
  }
  if (bytes.length < 24 || !bytes.subarray(0, 8).equals(PNG_SIGNATURE)) {
    return problem(422, 'unprocessable_content', 'The logo cannot be stored.', [
      {
        pointer: '/image',
        message: 'The logo is not a PNG; only image/png is taken.',
      },
    ]);
  }
  return {
    width: bytes.readUInt32BE(16),
    height: bytes.readUInt32BE(20),
    image: bytes,
    sha256: createHash('sha256').update(bytes).digest('hex'),
    updatedAt: '2026-12-01T09:00:00.000Z',
  };
}

export interface FakeBrandLogos {
  /**
   * The admin API's answer to `method` on `…/brand/logos[/<scheme>]` of `realmId`, or
   * `undefined` when `rest` names no logo route.
   */
  route(
    method: string,
    rest: readonly string[],
    realmId: string,
    body: unknown,
    headers: Headers
  ): { readonly operation: string; run(): Response } | undefined;
  /** The realm's stored logo of `scheme`, as the admin API shows it, or `null`. */
  logoOf(
    realmId: string,
    scheme: 'light' | 'dark'
  ): Record<string, unknown> | null;
  /** The same logo with its bytes, as the realm's sign-in pages load it (#1599). */
  pictureOf(realmId: string, scheme: 'light' | 'dark'): FakePicture | undefined;
}

export function createFakeBrandLogos(): FakeBrandLogos {
  const logos = new Map<string, FakeLogo>();
  const keyOf = (realmId: string, scheme: string) => `${realmId}/${scheme}`;

  function logoOf(
    realmId: string,
    scheme: 'light' | 'dark'
  ): Record<string, unknown> | null {
    const logo = logos.get(keyOf(realmId, scheme));
    return logo === undefined ? null : representation(logo);
  }

  function put(
    realmId: string,
    scheme: 'light' | 'dark',
    body: unknown,
    headers: Headers
  ) {
    const key = keyOf(realmId, scheme);
    const taken = takeUpload(logos.get(key), body, headers);
    if (taken instanceof Response) return taken;
    const logo: FakeLogo = { scheme, ...taken };
    logos.set(key, logo);
    return json(200, representation(logo), { etag: `"${logo.sha256}"` });
  }

  return {
    route(method, rest, realmId, body, headers) {
      const [brand, resource, scheme, ...more] = rest;
      if (brand !== 'brand' || resource !== 'logos' || more.length > 0)
        return undefined;
      if (scheme === undefined) {
        if (method !== 'GET') return undefined;
        return {
          operation: 'realms.brand.logos.list',
          run: () =>
            json(200, {
              light: logoOf(realmId, 'light'),
              dark: logoOf(realmId, 'dark'),
            }),
        };
      }
      if (scheme !== 'light' && scheme !== 'dark') return undefined;
      const key = keyOf(realmId, scheme);
      if (method === 'GET') {
        return {
          operation: 'realms.brand.logos.get',
          run: () => {
            const logo = logos.get(key);
            if (logo === undefined)
              return problem(404, 'not_found', 'Not Found');
            return json(
              200,
              { ...representation(logo), image: logo.image.toString('base64') },
              { etag: `"${logo.sha256}"` }
            );
          },
        };
      }
      if (method === 'PUT') {
        return {
          operation: 'realms.brand.logos.put',
          run: () => put(realmId, scheme, body, headers),
        };
      }
      if (method === 'DELETE') {
        return {
          operation: 'realms.brand.logos.delete',
          run: () => {
            if (!logos.delete(key))
              return problem(404, 'not_found', 'Not Found');
            return new Response(null, { status: 204 });
          },
        };
      }
      return undefined;
    },
    logoOf,
    pictureOf: (realmId, scheme) => logos.get(keyOf(realmId, scheme)),
  };
}
