import { createHash } from 'node:crypto';
import { existsSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, beforeEach, describe, expect, it } from 'vitest';

import {
  addonFileNames,
  type AddonLoader,
  libcOfReport,
  loadNativeAddon,
  type NativeMlDsaAddon,
} from './addon';

const sha256 = (data: Buffer) =>
  createHash('sha256').update(data).digest('hex');

const FAKE_ADDON: NativeMlDsaAddon = {
  mldsa44PublicKeyFromSeed: () => new Uint8Array(1312),
  mldsa44Sign: () => new Uint8Array(2420),
  mldsa44Verify: () => true,
  mldsa65PublicKeyFromSeed: () => new Uint8Array(1952),
  mldsa65Sign: () => new Uint8Array(3309),
  mldsa65Verify: () => true,
  mldsa87PublicKeyFromSeed: () => new Uint8Array(2592),
  mldsa87Sign: () => new Uint8Array(4627),
  mldsa87Verify: () => true,
};

describe('addonFileNames (#1196)', () => {
  it('names a Linux binding by its C library', () => {
    expect(
      addonFileNames({ platform: 'linux', arch: 'x64', libc: 'gnu' })[0]
    ).toBe('qauth-crypto-native.linux-x64-gnu.node');
    expect(
      addonFileNames({ platform: 'linux', arch: 'x64', libc: 'musl' })[0]
    ).toBe('qauth-crypto-native.linux-x64-musl.node');
    expect(
      addonFileNames({ platform: 'linux', arch: 'arm64', libc: 'musl' })[0]
    ).toBe('qauth-crypto-native.linux-arm64-musl.node');
    expect(
      addonFileNames({ platform: 'linux', arch: 'arm64', libc: 'gnu' })[0]
    ).toBe('qauth-crypto-native.linux-arm64-gnu.node');
  });

  it('never offers the other C library: a glibc binding on Alpine is no candidate', () => {
    const names = addonFileNames({
      platform: 'linux',
      arch: 'x64',
      libc: 'musl',
    });
    expect(names.some((name) => name.includes('-gnu'))).toBe(false);
  });

  it('names the macOS and Windows bindings as napi build --platform does', () => {
    expect(addonFileNames({ platform: 'darwin', arch: 'arm64' })[0]).toBe(
      'qauth-crypto-native.darwin-arm64.node'
    );
    expect(addonFileNames({ platform: 'win32', arch: 'x64' })[0]).toBe(
      'qauth-crypto-native.win32-x64-msvc.node'
    );
  });
});

describe('libcOfReport', () => {
  it('reads glibc from a report that carries its runtime version', () => {
    expect(libcOfReport({ header: { glibcVersionRuntime: '2.39' } })).toBe(
      'gnu'
    );
  });

  it('reads musl from a report without it, as on Alpine', () => {
    expect(libcOfReport({ header: {} })).toBe('musl');
    expect(libcOfReport({})).toBe('musl');
  });

  it('reads this host consistently with how its Node.js was built', () => {
    const report = process.report.getReport() as {
      header?: { glibcVersionRuntime?: string };
    };
    const expected =
      report.header?.glibcVersionRuntime === undefined ? 'musl' : 'gnu';
    expect(libcOfReport(report)).toBe(expected);
  });
});

describe('loadNativeAddon', () => {
  const NAME = 'qauth-crypto-native.linux-x64-musl.node';
  const BYTES = Buffer.from('pretend this is a compiled ML-DSA-65 binding');
  let dir: string;
  let path: string;
  let loads: string[];
  let warnings: string[];

  /** A loader that finds the binding in the temp directory, as `from`, and nothing else. */
  function loader(
    load: (path: string) => NativeMlDsaAddon = () => FAKE_ADDON,
    from = '..'
  ): AddonLoader {
    return {
      resolve: (specifier) => {
        // As Node's resolver: a specifier names a file only when the file is there.
        if (specifier === `${from}/${NAME}` && existsSync(path)) return path;
        throw Object.assign(new Error(`Cannot find module '${specifier}'`), {
          code: 'MODULE_NOT_FOUND',
        });
      },
      load: (file) => {
        loads.push(file);
        return load(file);
      },
      warn: (message) => warnings.push(message),
    };
  }

  beforeEach(() => {
    dir = mkdtempSync(join(tmpdir(), 'qauth-addon-load-'));
    path = join(dir, NAME);
    loads = [];
    warnings = [];
  });

  afterEach(() => {
    rmSync(dir, { recursive: true, force: true });
  });

  it('is absent when no candidate exists, and names what it looked for', () => {
    const names = addonFileNames({
      platform: 'linux',
      arch: 'x64',
      libc: 'musl',
    });
    const outcome = loadNativeAddon(names, 'enforce', loader());
    expect(outcome).toEqual({
      status: { state: 'absent', expected: names },
      addon: null,
    });
    expect(loads).toEqual([]);
  });

  it.each([
    ['beside the module, as in the auth server’s bundle', '.'],
    ['one level up, as from source', '..'],
    ['two levels up, as in a compiled layout', '../..'],
  ])('finds a binding %s', (_layout, from) => {
    writeFileSync(path, BYTES);
    writeFileSync(`${path}.sha256`, `${sha256(BYTES)}  ${NAME}\n`);
    const outcome = loadNativeAddon([NAME], 'enforce', loader(undefined, from));
    expect(outcome.status).toMatchObject({
      state: 'loaded',
      integrity: 'verified',
    });
    expect(loads).toEqual([path]);
  });

  it('loads a binding whose sidecar matches, and reports its digest', () => {
    writeFileSync(path, BYTES);
    writeFileSync(`${path}.sha256`, `${sha256(BYTES)}  ${NAME}\n`);
    const outcome = loadNativeAddon([NAME], 'enforce', loader());
    expect(outcome.addon).toBe(FAKE_ADDON);
    expect(outcome.status).toEqual({
      state: 'loaded',
      file: NAME,
      digest: sha256(BYTES),
      integrity: 'verified',
      diagnostics: [],
    });
    expect(warnings).toEqual([]);
  });

  it('refuses a binding whose bytes do not match its sidecar, and never loads it', () => {
    writeFileSync(path, Buffer.concat([BYTES, Buffer.from([0])]));
    writeFileSync(`${path}.sha256`, `${sha256(BYTES)}  ${NAME}\n`);
    for (const mode of ['enforce', 'permissive'] as const) {
      const outcome = loadNativeAddon([NAME], mode, loader());
      expect(outcome.addon).toBeNull();
      expect(outcome.status).toMatchObject({ state: 'refused', file: NAME });
      expect(
        outcome.status.state === 'refused' && outcome.status.reasons.join()
      ).toMatch(/checksum mismatch/);
    }
    expect(loads).toEqual([]);
  });

  it('refuses a binding without a sidecar under enforce', () => {
    writeFileSync(path, BYTES);
    const outcome = loadNativeAddon([NAME], 'enforce', loader());
    expect(outcome.status).toMatchObject({ state: 'refused', file: NAME });
    expect(loads).toEqual([]);
  });

  it('loads a binding without a sidecar under permissive, unverified and with a warning', () => {
    writeFileSync(path, BYTES);
    const outcome = loadNativeAddon([NAME], 'permissive', loader());
    expect(outcome.status).toMatchObject({
      state: 'loaded',
      integrity: 'unverified',
      digest: sha256(BYTES),
    });
    expect(warnings).toHaveLength(1);
    expect(warnings[0]).toMatch(/without provenance/);
  });

  it('refuses a verified binding that fails to load, naming the failure', () => {
    writeFileSync(path, BYTES);
    writeFileSync(`${path}.sha256`, `${sha256(BYTES)}  ${NAME}\n`);
    const outcome = loadNativeAddon(
      [NAME],
      'enforce',
      loader(() => {
        throw new Error('Error relocating: symbol not found');
      })
    );
    expect(outcome.addon).toBeNull();
    expect(outcome.status).toMatchObject({ state: 'refused', file: NAME });
    expect(
      outcome.status.state === 'refused' && outcome.status.reasons.join()
    ).toMatch(/symbol not found/);
  });

  it('stops at a binding that fails to load, and never falls back to a later candidate', () => {
    const generic = 'qauth-crypto-native.linux-x64.node';
    const genericPath = join(dir, generic);
    for (const [file, name] of [
      [path, NAME],
      [genericPath, generic],
    ] as const) {
      writeFileSync(file, BYTES);
      writeFileSync(`${file}.sha256`, `${sha256(BYTES)}  ${name}\n`);
    }
    const twoBindings: AddonLoader = {
      resolve: (specifier) => {
        if (specifier === `../${NAME}`) return path;
        if (specifier === `../${generic}`) return genericPath;
        throw Object.assign(new Error(`Cannot find module '${specifier}'`), {
          code: 'MODULE_NOT_FOUND',
        });
      },
      load: (file) => {
        loads.push(file);
        if (file === path)
          throw new Error('Error relocating: symbol not found');
        return FAKE_ADDON;
      },
      warn: (message) => warnings.push(message),
    };

    const outcome = loadNativeAddon([NAME, generic], 'enforce', twoBindings);

    expect(outcome.addon).toBeNull();
    expect(outcome.status).toMatchObject({ state: 'refused', file: NAME });
    expect(loads).toEqual([path]);
  });
});
