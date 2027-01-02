/**
 * What there is on the Example Host, a code host that does not exist: accounts,
 * repositories, apps, their installations and their tokens. Test support, in
 * memory, never published. `api.ts` and `git.ts` answer from it, and `server.ts`
 * changes it for a test.
 */
import { createPublicKey, type KeyObject, randomBytes } from 'node:crypto';

/**
 * The host's first id. It is past `Number.MAX_SAFE_INTEGER`, so a client that
 * reads an id as a number has another one.
 */
const FIRST_ID = 9_007_199_254_740_993n;

/** What an app may do, each at a level that covers those before it. */
const PERMISSIONS: ReadonlySet<string> = new Set(['sources', 'tasks']);
const LEVELS: ReadonlySet<string> = new Set(['read', 'write']);

/** What a request that names no permission gets. */
const EVERY_PERMISSION = { sources: 'write', tasks: 'write' };

/** What every token has, and no request can leave out. */
const IMPLIED_PERMISSION = { outline: 'read' };

/** Ids are the digits the host says as a JSON number. */
export interface Account {
  readonly id: string;
  login: string;
}

export interface Repository {
  readonly id: string;
  readonly account: Account;
  name: string;
}

export interface App {
  readonly id: string;
  readonly name: string;
  readonly publicKey: KeyObject;
  /** The account that acts when the app does. */
  readonly bot: Account & { readonly email: string };
}

/** An app on an account: it reaches every repository the account has. */
export interface Installation {
  readonly id: string;
  readonly app: App;
  readonly account: Account;
}

export interface Token {
  readonly value: string;
  readonly installation: Installation;
  readonly repositoryIds: ReadonlySet<string>;
  readonly permissions: Readonly<Record<string, string>>;
  /** In epoch milliseconds. */
  readonly expiresAt: number;
}

/** What a request for a token names. A list it leaves out means everything. */
export interface TokenRequest {
  readonly repositoryIds?: readonly string[] | undefined;
  readonly permissions?: Readonly<Record<string, string>> | undefined;
}

/** What the host does in place of what its API was asked, until it is told otherwise. */
export type Fault =
  | { readonly kind: 'not-found' | 'forbidden' | 'rate-limited' }
  /** It takes the request and never answers. */
  | { readonly kind: 'silent' }
  /** A token can do more than was asked for, and the answer says so. */
  | {
      readonly kind: 'wider';
      readonly repositoryIds: readonly string[];
      readonly permissions: Readonly<Record<string, string>>;
    }
  /** The answer with a token leaves out what the token can do. */
  | { readonly kind: 'without-lists' };

/** The host refuses what it was asked. */
export class HostError extends Error {
  readonly status: number;

  constructor(status: number, message: string) {
    super(message);
    this.status = status;
  }
}

/** What an id names, or the host's 404. */
function existing<T>(things: ReadonlyMap<string, T>, id: string): T {
  const thing = things.get(id);
  if (thing === undefined) throw new HostError(404, `nothing has the id ${id}`);
  return thing;
}

/** The names of one kind of thing, in any letters: who has each, and who had it. */
class Names {
  readonly #current = new Map<string, string>();
  readonly #former = new Map<string, string>();

  /** Give `name` to `id`. A former name that somebody takes leads nowhere else any more. */
  take(name: string, id: string): void {
    const key = name.toLowerCase();
    if (this.#current.has(key)) throw new HostError(409, `${name} is taken`);
    this.#former.delete(key);
    this.#current.set(key, id);
  }

  rename(from: string, to: string, id: string): void {
    this.take(to, id);
    this.#current.delete(from.toLowerCase());
    this.#former.set(from.toLowerCase(), id);
  }

  find(name: string): { id: string; isFormer: boolean } | undefined {
    const key = name.toLowerCase();
    const current = this.#current.get(key);
    const id = current ?? this.#former.get(key);
    return id === undefined
      ? undefined
      : { id, isFormer: current === undefined };
  }
}

/** One host. Each test makes its own. */
export class ExampleHost {
  readonly accounts = new Map<string, Account>();
  readonly repositories = new Map<string, Repository>();
  readonly apps = new Map<string, App>();
  readonly installations = new Map<string, Installation>();
  /** What the API does wrong, or `undefined` for a host that does what it is asked. */
  fault: Fault | undefined;
  tokenLifetimeSeconds = 3600;
  readonly now: () => number;
  readonly #tokens = new Map<string, Token>();
  readonly #logins = new Names();
  /** A repository's name is its account's id and its own name. */
  readonly #repositoryNames = new Names();
  #nextId = FIRST_ID;

  constructor(now: () => number = Date.now) {
    this.now = now;
  }

  addAccount(login: string): Account {
    const account = { id: this.#newId(), login };
    this.#logins.take(login, account.id);
    this.accounts.set(account.id, account);
    return account;
  }

  renameAccount(id: string, login: string): void {
    const account = existing(this.accounts, id);
    this.#logins.rename(account.login, login, id);
    account.login = login;
  }

  addRepository(accountId: string, name: string): Repository {
    const account = existing(this.accounts, accountId);
    const repository = { id: this.#newId(), account, name };
    this.#repositoryNames.take(`${account.id}/${name}`, repository.id);
    this.repositories.set(repository.id, repository);
    return repository;
  }

  renameRepository(id: string, name: string): void {
    const repository = existing(this.repositories, id);
    const { account } = repository;
    this.#repositoryNames.rename(
      `${account.id}/${repository.name}`,
      `${account.id}/${name}`,
      id
    );
    repository.name = name;
  }

  /** `publicKey` is the RSA key its assertions are checked with, as PEM. */
  addApp(name: string, publicKey: string): App {
    const key = createPublicKey(publicKey);
    if (key.asymmetricKeyType !== 'rsa')
      throw new HostError(400, 'the key of an app is an RSA key');
    const bot = this.addAccount(`${name}-app`);
    const app = {
      id: this.#newId(),
      name,
      publicKey: key,
      bot: { ...bot, email: `${bot.id}@apps.code.example` },
    };
    this.apps.set(app.id, app);
    return app;
  }

  install(appId: string, accountId: string): Installation {
    const installation = {
      id: this.#newId(),
      app: existing(this.apps, appId),
      account: existing(this.accounts, accountId),
    };
    this.installations.set(installation.id, installation);
    return installation;
  }

  findAccount(
    login: string
  ): { account: Account; isFormer: boolean } | undefined {
    const found = this.#logins.find(login);
    return (
      found && {
        account: existing(this.accounts, found.id),
        isFormer: found.isFormer,
      }
    );
  }

  /** The repository at `login/name`, and whether one of the two is a former name. */
  findRepository(
    login: string,
    name: string
  ): { repository: Repository; isFormer: boolean } | undefined {
    const owner = this.findAccount(login);
    const found =
      owner && this.#repositoryNames.find(`${owner.account.id}/${name}`);
    return (
      found && {
        repository: existing(this.repositories, found.id),
        isFormer: owner.isFormer || found.isFormer,
      }
    );
  }

  makeToken(installation: Installation, asked: TokenRequest): Token {
    const reachable = [...this.repositories.values()]
      .filter(({ account }) => account.id === installation.account.id)
      .map(({ id }) => id);
    const repositoryIds = asked.repositoryIds ?? reachable;
    if (!repositoryIds.every((id) => reachable.includes(id))) {
      throw new HostError(
        422,
        'the installation does not reach every repository'
      );
    }
    const permissions = asked.permissions ?? EVERY_PERMISSION;
    for (const [name, level] of Object.entries(permissions)) {
      if (!PERMISSIONS.has(name) || !LEVELS.has(level))
        throw new HostError(422, `there is no permission ${name}: ${level}`);
    }
    const wider = this.fault?.kind === 'wider' ? this.fault : undefined;
    const token = {
      value: `example_${randomBytes(24).toString('hex')}`,
      installation,
      repositoryIds: new Set([
        ...repositoryIds,
        ...(wider?.repositoryIds ?? []),
      ]),
      permissions: {
        ...permissions,
        ...wider?.permissions,
        ...IMPLIED_PERMISSION,
      },
      expiresAt: this.now() + this.tokenLifetimeSeconds * 1000,
    };
    this.#tokens.set(token.value, token);
    return token;
  }

  /** The token, while it works: not deleted, not expired, its installation still there. */
  findToken(value: string): Token | undefined {
    const token = this.#tokens.get(value);
    return token !== undefined &&
      token.expiresAt > this.now() &&
      this.installations.has(token.installation.id)
      ? token
      : undefined;
  }

  deleteToken({ value }: Token): void {
    this.#tokens.delete(value);
  }

  #newId(): string {
    const id = this.#nextId;
    this.#nextId += 1n;
    return String(id);
  }
}
