import type { SsfPollSetSignatures } from '../lib/schema/ssf';
import type { SsfStreamKey } from './ssf-streams';

/** A signed SET to keep for a poll stream's receiver (#1659). */
export interface NewSsfPollSet {
  readonly streamId: string;
  /** The SET's `jti`: its event's id. */
  readonly jti: string;
  /** The compact JWS. */
  readonly compactSet: string;
  /** Its detached signatures; `null` for a SET that is not hybrid. */
  readonly pqcSignatures: SsfPollSetSignatures | null;
  /** When it is stored, epoch ms. */
  readonly now: number;
  /** When it is given up, epoch ms. */
  readonly expiresAt: number;
}

/** A SET as a poll hands it out. */
export interface SsfPollSet {
  readonly jti: string;
  readonly compactSet: string;
  /** Whether the row holds detached signatures of it: {@link SsfPollSetsRepository.signatures}. */
  readonly hybrid: boolean;
}

/** What one poll reads. */
export interface SsfPollRead {
  /** The SETs, oldest event first. */
  readonly sets: readonly SsfPollSet[];
  /** Whether more wait than `sets` holds. */
  readonly moreAvailable: boolean;
}

/** An error a receiver reported for one SET. */
export interface SsfPollSetError {
  readonly jti: string;
  /** A short class such as `set_invalid_key`; never the receiver's own words. */
  readonly errorClass: string;
}

/** The SETs of one stream that nobody acknowledged in time. */
export interface SsfExpiredPollSets {
  readonly realmId: string;
  readonly streamId: string;
  readonly count: number;
}

/**
 * The signed SETs that wait for the receivers of poll streams (RFC 8936,
 * #1659).
 *
 * `isFull` and `store` are the delivery role's, which never reads a stored
 * SET back; the rest serve the poll route and the expiry job, on `api`. The
 * caller has checked that a stream it names is its receiver's own; `read`
 * checks it again, as it may run while a poll waits.
 */
export interface SsfPollSetsRepository {
  /** Whether at least `limit` SETs wait on the stream at `now`. */
  isFull(streamId: string, limit: number, now: number): Promise<boolean>;
  /**
   * Keep a SET while its stream is an enabled poll stream. `true` when it is
   * kept, or was already; `false` when the stream was paused, changed or
   * deleted meanwhile. A change of the stream that runs at the same time waits
   * for it, or it for the change.
   */
  store(set: NewSsfPollSet): Promise<boolean>;
  /** Those of the streams that have a SET to hand out at `now`. */
  streamsWithSets(
    streamIds: readonly string[],
    now: number
  ): Promise<readonly string[]>;
  /**
   * At most `limit` SETs of the receiver's stream, oldest event first. None
   * while the stream is not enabled, or its receiver or realm may not receive
   * events. A `limit` of 0 tells only whether any wait.
   */
  read(key: SsfStreamKey, limit: number, now: number): Promise<SsfPollRead>;
  /**
   * The detached signatures of the stream's hybrid SETs named, by `jti`: some
   * 30 KB each, so `read` leaves them out.
   */
  signatures(
    streamId: string,
    jtis: readonly string[]
  ): Promise<ReadonlyMap<string, SsfPollSetSignatures>>;
  /** Delete the stream's SETs the receiver acknowledged; an unknown `jti` is ignored. */
  acknowledge(streamId: string, jtis: readonly string[]): Promise<number>;
  /**
   * Delete the stream's SETs the receiver found invalid, and record each error
   * on its delivery, which the stream's status shows. An unknown `jti` is ignored.
   */
  fail(
    streamId: string,
    errors: readonly SsfPollSetError[],
    now: number
  ): Promise<number>;
  /**
   * Give up at most `limit` SETs whose time ran out by `now`, as `fail` does,
   * with `errorClass`. Returns the streams they were of; empty once none is left.
   */
  expire(
    errorClass: string,
    limit: number,
    now: number
  ): Promise<readonly SsfExpiredPollSets[]>;
}
