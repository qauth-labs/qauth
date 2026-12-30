import { SSF_POLL_WAITING_PER_STREAM } from './constants';

/** How often the waiting streams are looked at, in milliseconds. */
const LOOK_INTERVAL_MS = 1000;

/** The part of a logger {@link SsfPollWaits} writes to. */
export interface SsfPollWaitsLogger {
  warn(object: object, message: string): void;
}

/** Options of {@link SsfPollWaits}. */
export interface SsfPollWaitsOptions {
  /** Which of the streams have a SET to hand out now. */
  readonly streamsWithSets: (
    streamIds: readonly string[]
  ) => Promise<readonly string[]>;
  /** `SSF_POLL_MAX_WAITING`: how many polls may wait in this process. */
  readonly maxWaiting: number;
  readonly log: SsfPollWaitsLogger;
}

/**
 * What a poll that would wait may do:
 *
 * - `wait`: it has a place, until `done` gives it back;
 * - `full`: this process holds as many as it may, or is stopping. The poll is
 *   answered at once, as one with `returnImmediately`;
 * - `busy`: as many as may already wait on the stream.
 */
export type SsfPollPlace =
  | {
      readonly kind: 'wait';
      /**
       * Wait for the stream. `true`: it may have a SET, so read again.
       * `false`: the wait is over at `deadline` (epoch ms), because `signal`
       * aborted or because the process stops. It never rejects.
       */
      readonly next: (
        deadline: number,
        signal: AbortSignal
      ) => Promise<boolean>;
      readonly done: () => void;
    }
  | { readonly kind: 'full' }
  | { readonly kind: 'busy' };

/**
 * The polls that wait in this process for a SET (RFC 8936 §2.5, #1659).
 *
 * While any waits, one query a second asks which of their streams have a SET,
 * however many wait: a waiting poll holds no database connection and runs no
 * query of its own. {@link wake} answers sooner when the SET is stored in this
 * process, which it is while one process holds every role.
 */
export class SsfPollWaits {
  readonly #options: SsfPollWaitsOptions;
  /** The places taken, by stream. */
  readonly #places = new Map<string, number>();
  /** What ends each wait, by stream. */
  readonly #waits = new Map<string, Set<(woken: boolean) => void>>();
  #taken = 0;
  #timer: NodeJS.Timeout | undefined;
  #looking = false;
  #failing = false;
  #closed = false;

  constructor(options: SsfPollWaitsOptions) {
    this.#options = options;
  }

  /** A place for a poll of the stream, or why it has none. */
  take(streamId: string): SsfPollPlace {
    if (this.#closed || this.#taken >= this.#options.maxWaiting)
      return { kind: 'full' };
    const onStream = this.#places.get(streamId) ?? 0;
    if (onStream >= SSF_POLL_WAITING_PER_STREAM) return { kind: 'busy' };
    this.#places.set(streamId, onStream + 1);
    this.#taken += 1;
    let held = true;
    return {
      kind: 'wait',
      next: (deadline, signal) => this.#next(streamId, deadline, signal),
      done: () => {
        if (!held) return;
        held = false;
        this.#taken -= 1;
        const left = (this.#places.get(streamId) ?? 1) - 1;
        if (left > 0) this.#places.set(streamId, left);
        else this.#places.delete(streamId);
      },
    };
  }

  /** The stream may have a SET now: its polls read again. */
  wake(streamId: string): void {
    for (const end of [...(this.#waits.get(streamId) ?? [])]) end(true);
  }

  /** End every wait, and let none begin: the server is stopping. */
  close(): void {
    this.#closed = true;
    for (const waits of [...this.#waits.values()])
      for (const end of [...waits]) end(false);
  }

  #next(
    streamId: string,
    deadline: number,
    signal: AbortSignal
  ): Promise<boolean> {
    const left = deadline - Date.now();
    if (this.#closed || signal.aborted || left <= 0)
      return Promise.resolve(false);
    return new Promise((resolve) => {
      const waits = this.#waits.get(streamId) ?? new Set();
      this.#waits.set(streamId, waits);
      const end = (woken: boolean): void => {
        clearTimeout(timer);
        signal.removeEventListener('abort', giveUp);
        waits.delete(end);
        if (waits.size === 0) this.#waits.delete(streamId);
        if (this.#waits.size === 0) {
          clearInterval(this.#timer);
          this.#timer = undefined;
        }
        resolve(woken);
      };
      const giveUp = (): void => end(false);
      const timer = setTimeout(giveUp, left);
      signal.addEventListener('abort', giveUp);
      waits.add(end);
      this.#timer ??= setInterval(() => void this.#look(), LOOK_INTERVAL_MS);
    });
  }

  /** Ask once which waiting streams have a SET. A slow answer delays the next look. */
  async #look(): Promise<void> {
    if (this.#looking) return;
    this.#looking = true;
    try {
      const ready = await this.#options.streamsWithSets([
        ...this.#waits.keys(),
      ]);
      this.#failing = false;
      for (const streamId of ready) this.wake(streamId);
    } catch (error) {
      // The polls wait on, and the next look asks again.
      if (!this.#failing) {
        this.#options.log.warn(
          { err: error },
          'the waiting SSF polls could not be looked at; they are asked for again every second'
        );
      }
      this.#failing = true;
    } finally {
      this.#looking = false;
    }
  }
}
