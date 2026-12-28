import type { FetchLike } from '@qauth-labs/node';

import { requestAddress } from './request-context';

/**
 * `send`, telling the realm which visitor a request is made for.
 *
 * The console calls the realm from its server's one address: the code and
 * token requests of every person. Each carries the address of the visitor it
 * serves in `X-Forwarded-For`, one address and never what the visitor sent in
 * that header, so the realm's limits per address count each visitor apart. The
 * auth server reads it only from an address its `TRUST_PROXY` names.
 *
 * The address is the one the console's own sign-in limit counts: the TCP peer,
 * or what a proxy named in `ACCOUNT_CONSOLE_TRUST_PROXY` reports. A request made for no
 * visitor, or for one whose address is not known, is sent without the header.
 */
export function withVisitorAddress(send: FetchLike): FetchLike {
  return (input, init) => {
    const address = requestAddress();
    if (address === undefined) return send(input, init);
    const headers = new Headers(init?.headers);
    headers.set('x-forwarded-for', address);
    return send(input, { ...init, headers });
  };
}
