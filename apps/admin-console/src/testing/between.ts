import type { FetchLike } from '@qauth-labs/node';

/**
 * TEST SUPPORT: a way from the console to the fake realm on which a test answers some requests itself, for
 * what the realm never does by itself (`between` of `createSignedInApp`).
 *
 * @param answers what the test answers, or nothing for a request the realm is to answer. `toRealm` asks the realm
 */
export const answering =
  (
    answers: (
      request: Request,
      toRealm: (request: Request) => Promise<Response>
    ) => Promise<Response | undefined> | Response | undefined
  ) =>
  (toRealm: FetchLike): FetchLike =>
  async (input, init) => {
    const request = new Request(input, init);
    const onward = async (asked: Request) =>
      toRealm(asked.url, {
        method: asked.method,
        headers: asked.headers,
        ...(asked.body === null ? {} : { body: await asked.text() }),
      });
    return (await answers(request.clone(), onward)) ?? onward(request);
  };

/** The realm, but every path that ends in `path` answers 503. */
export const without = (path: string) =>
  answering(({ url }) =>
    new URL(url).pathname.endsWith(path)
      ? new Response(null, { status: 503 })
      : undefined
  );
