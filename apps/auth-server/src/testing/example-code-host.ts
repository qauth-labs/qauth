import type { KeyObject } from 'node:crypto';
import { join, resolve } from 'node:path';
import { pathToFileURL } from 'node:url';

import type { AppOptions } from '../app/app';

/**
 * TEST SUPPORT — the Example Host, a code host that does not exist, and the adapter
 * for it: the plugin SDK's example (#1668), which nothing of the server may import. It
 * is loaded by its path, as a package from another repository would be by its name.
 */

const EXAMPLE = resolve(
  __dirname,
  '../../../../libs/sdk/plugin-sdk/examples/minimal-credential-adapter/src'
);
const SDK = resolve(
  __dirname,
  '../../../../libs/sdk/plugin-sdk/src/credential-adapter/index.ts'
);

/** The program that serves the host over https: `node <this>`. */
export const EXAMPLE_HOST_PROGRAM = join(EXAMPLE, 'mock-host/main.ts');

/** The npm name the example adapter is listed under in a suite. */
export const EXAMPLE_ADAPTER_PACKAGE = '@example/qauth-adapter-example-host';
/** Its name: what the route and an agent type's rights have. */
export const EXAMPLE_ADAPTER = 'example-host';

interface EgressRequest {
  readonly method: string;
  readonly url: string;
  readonly headers?: Readonly<Record<string, string>>;
  readonly body?: string | Uint8Array;
}

/** What a suite does with the host in its own process. */
export interface ExampleHost {
  fault:
    | {
        readonly kind:
          | 'not-found'
          | 'forbidden'
          | 'rate-limited'
          | 'silent'
          | 'without-lists';
      }
    | {
        readonly kind: 'wider';
        readonly repositoryIds: readonly string[];
        readonly permissions: Readonly<Record<string, string>>;
      }
    | undefined;
  addAccount(login: string): { readonly id: string };
  addRepository(accountId: string, name: string): { readonly id: string };
  addApp(name: string, publicKey: string): { readonly id: string };
  install(appId: string, accountId: string): { readonly id: string };
  findToken(value: string): object | undefined;
}

export interface ExampleCodeHost {
  /** What `AppOptions.credentialService` takes, but for the identity. */
  readonly packages: Required<
    Pick<
      NonNullable<AppOptions['credentialService']>,
      'importPackage' | 'readManifest'
    >
  >;
  newHost(): ExampleHost;
  /** What a host in this process answers; it throws for one that does not answer. */
  ask(
    host: ExampleHost,
    request: EgressRequest
  ): {
    readonly status: number;
    readonly headers: Readonly<Record<string, string>>;
    readonly body: Uint8Array;
  };
  newAppKey(): {
    readonly publicKey: KeyObject;
    readonly privateKey: KeyObject;
  };
  signAssertion(
    privateKey: KeyObject,
    claims: Readonly<Record<string, unknown>>
  ): string;
}

const load = (path: string): Promise<Record<string, unknown>> =>
  import(/* @vite-ignore */ pathToFileURL(path).href);

/** The example, loaded. */
export async function loadExampleCodeHost(): Promise<ExampleCodeHost> {
  const [plugin, host, scenario, sdk] = await Promise.all([
    load(join(EXAMPLE, 'index.ts')),
    load(join(EXAMPLE, 'mock-host/host.ts')),
    load(join(EXAMPLE, 'scenario.ts')),
    load(SDK),
  ]);
  const Host = host['ExampleHost'] as new () => ExampleHost;
  const manifestOf = sdk['credentialAdapterManifest'] as (
    plugin: object
  ) => object;
  const manifest = JSON.stringify(manifestOf(plugin));
  return {
    packages: {
      importPackage: async () => plugin,
      readManifest: async () => manifest,
    },
    newHost: () => new Host(),
    ask: scenario['askInProcess'] as ExampleCodeHost['ask'],
    newAppKey: scenario['createAppKey'] as ExampleCodeHost['newAppKey'],
    signAssertion: scenario[
      'signAssertion'
    ] as ExampleCodeHost['signAssertion'],
  };
}
