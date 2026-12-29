import type { EgressClient } from '@qauth-labs/fastify-plugin-egress';
import type { FakeProvider } from '@qauth-labs/fastify-plugin-federation/src/testing/upstream-oidc-fixtures';

/**
 * TEST SUPPORT — an egress client that answers every call from the fake provider whose
 * issuer the URL is under, and refuses any other.
 */
export function fakeProviderEgress(
  providers: readonly FakeProvider[]
): () => EgressClient {
  const owner = (url: URL) =>
    providers.find((provider) => url.href.startsWith(`${provider.issuer}/`));
  return () => ({
    async request(call) {
      const url = new URL(String(call.url));
      const provider = owner(url);
      if (provider === undefined) {
        throw new Error(
          `no fake provider answers ${url.origin}${url.pathname}`
        );
      }
      const answer = await provider.answer({
        method: call.method,
        url: url.href,
        ...(call.headers === undefined ? {} : { headers: call.headers }),
        ...(call.body === undefined ? {} : { body: call.body }),
      });
      return {
        status: answer.status,
        headers: answer.headers,
        body: Buffer.from(answer.body),
        url: answer.url,
        redirects: 0,
      };
    },
    async validateDestination(url) {
      const parsed = new URL(String(url));
      if (owner(parsed) === undefined) {
        throw new Error(
          `no fake provider answers ${parsed.origin}${parsed.pathname}`
        );
      }
      return {
        url: parsed.href,
        host: parsed.hostname,
        port: 443,
        addresses: ['192.0.2.10'],
      };
    },
    counts: () => ({}),
    keyExchanges: () => ({}),
  });
}
