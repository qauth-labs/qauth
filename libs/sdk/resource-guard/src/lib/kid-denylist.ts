/**
 * The `kid` deny-list a guard holds (ADR-019 Decision 9, #668).
 *
 * A key named here verifies nothing, whatever a JWKS lists: a token whose
 * header names it is refused before any fetch, and the key is dropped from
 * every key set the guard has cached. A verified key-retirement security
 * event puts the key's `kid` here at once; without the event, the guard drops
 * the key at its next JWKS fetch, because the authorization server unpublishes
 * a retired key.
 *
 * The list lives in memory, in one guard of one process: replicas of a
 * resource server each hold their own. A process that restarts starts empty
 * and fetches the JWKS afresh, which no longer lists a retired key, so nothing
 * is lost.
 */
export class KidDenylist {
  readonly #kids = new Set<string>();
  #version = 0;

  /** @param kids `kid`s to deny from the start. */
  constructor(kids: Iterable<string> = []) {
    // A string is iterable too, and would deny its characters, not the kid.
    if (typeof kids === 'string') {
      throw new TypeError('denied kids are a list of kids, not one string');
    }
    for (const kid of kids) this.deny(kid);
  }

  /**
   * Deny `kid`. Takes effect at once: the next token that names it is
   * refused. Denying a `kid` twice changes nothing.
   *
   * @returns whether the `kid` was newly denied.
   */
  deny(kid: string): boolean {
    if (typeof kid !== 'string' || kid.length === 0) {
      throw new TypeError('a denied kid is a non-empty string');
    }
    if (this.#kids.has(kid)) return false;
    this.#kids.add(kid);
    this.#version += 1;
    return true;
  }

  /** Whether `kid` is denied. */
  has(kid: unknown): boolean {
    return typeof kid === 'string' && this.#kids.has(kid);
  }

  /** The denied `kid`s, in the order they were denied. */
  list(): string[] {
    return [...this.#kids];
  }

  /**
   * A number that changes whenever a `kid` is denied, so a key set built
   * before the change knows to drop the newly denied key.
   */
  get version(): number {
    return this.#version;
  }
}
