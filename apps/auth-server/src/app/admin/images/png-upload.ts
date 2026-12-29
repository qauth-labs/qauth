import { createHash } from 'node:crypto';
import { parentPort, workerData } from 'node:worker_threads';
import { crc32, inflateSync } from 'node:zlib';

import { PNG } from 'pngjs';

/**
 * THE CHECK AND RE-ENCODING OF AN UPLOADED PICTURE: a realm's brand logo
 * (#695, `../realms/brand-logo-image.ts`) and the icon of an upstream identity
 * provider (#714, `../upstream-providers/provider-icon.ts`), each within its
 * own bounds ({@link PngImageRules}). An admin uploads a picture as a base64
 * PNG; the server keeps only a PNG it wrote itself, so what a sign-in page or
 * a mail serves later carries nothing the uploader put beside the pixels.
 *
 * In order, each step before the next costs more:
 *
 * 1. **Size.** The decoded upload is at most `maxUploadBytes`, or it is
 *    refused unread.
 * 2. **Type.** PNG only: the PNG signature, else refused, naming a JPEG, GIF,
 *    WebP or SVG it recognises. No other format is decoded at all.
 * 3. **Structure, before any inflation.** The first chunk is a well-formed
 *    `IHDR` whose width and height are 1 to `maxDimension`, with a known bit
 *    depth and colour type; every chunk is whole and its CRC holds; an
 *    unknown critical chunk is refused; the stream ends with `IEND`. A
 *    picture that claims more pixels than the bound is refused here, before a
 *    byte is inflated.
 * 4. **Inflation, bounded.** The image data is inflated with a ceiling of
 *    exactly what its dimensions need, so a decompression bomb stops at that
 *    ceiling and is refused. pngjs bounds its own inflation only for a
 *    non-interlaced image (`lib/parser-sync.js`), so this step bounds both.
 * 5. **Decoding.** pngjs decodes only the critical chunks and `tRNS` (which
 *    changes the pixels), copied from the checked stream: every other
 *    ancillary chunk (text, EXIF, ICC, gamma, time) and anything after
 *    `IEND` never reaches it.
 * 6. **Re-encoding.** The pixels are written as a new PNG, 8-bit RGBA,
 *    non-interlaced, with no ancillary chunk; one over `maxStoredBytes` is
 *    refused.
 *
 * Pure and synchronous: the caller decides what a refusal answers. The work
 * grows with the pixels, up to seconds, so the server runs it on a thread
 * (`./png-reencoder.ts`), whose program is this file: Node strips its types
 * from source, and in the bundle it is `png-reencode.js`
 * (`apps/auth-server/esbuild.config.cjs`). So it imports `node:` builtins and
 * pngjs only, and uses erasable TypeScript syntax only. The code at the bottom
 * runs only on that thread.
 */

/** The media type of every stored picture. */
export const PNG_MEDIA_TYPE = 'image/png';

/** The bounds of one kind of upload. */
export interface PngImageRules {
  /** What a refusal calls the picture: `logo`, `icon`. */
  readonly noun: string;
  /** The most bytes an upload may have once its base64 is decoded. */
  readonly maxUploadBytes: number;
  /** The largest width or height, in pixels. */
  readonly maxDimension: number;
  /** The most bytes the re-encoded picture may have; the database's CHECK holds the same. */
  readonly maxStoredBytes: number;
}

/** Why an upload is refused. */
export type PngImageRefusal =
  /** The decoded upload is over {@link PngImageRules.maxUploadBytes}. */
  | 'too_large'
  /** It is not a PNG. */
  | 'unsupported_type'
  /** It is a PNG that does not parse, or whose CRCs or image data are wrong. */
  | 'malformed'
  /** Its width or height is outside 1 to {@link PngImageRules.maxDimension}. */
  | 'dimensions'
  /** The re-encoded PNG is over {@link PngImageRules.maxStoredBytes}. */
  | 'stored_too_large';

/** An upload the check refuses: its reason, and a message that names no byte of it. */
export class PngImageError extends Error {
  override readonly name = 'PngImageError';

  readonly reason: PngImageRefusal;

  constructor(reason: PngImageRefusal, message: string) {
    super(message);
    this.reason = reason;
  }
}

/** An uploaded picture as the server stores it. */
export interface ReencodedPng {
  readonly mediaType: typeof PNG_MEDIA_TYPE;
  readonly width: number;
  readonly height: number;
  /** The re-encoded PNG. */
  readonly image: Buffer;
  /** The lower-case hex SHA-256 of {@link image}. */
  readonly sha256: string;
}

const PNG_SIGNATURE = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
]);

/** The length, type and CRC around a chunk's data. */
const CHUNK_OVERHEAD = 12;

/** The bit depths each colour type allows, by colour type. */
const ALLOWED_DEPTHS: Readonly<Record<number, readonly number[]>> = {
  0: [1, 2, 4, 8, 16], // greyscale
  2: [8, 16], // truecolour
  3: [1, 2, 4, 8], // indexed
  4: [8, 16], // greyscale with alpha
  6: [8, 16], // truecolour with alpha
};

/** The samples per pixel of each colour type. */
const CHANNELS: Readonly<Record<number, number>> = {
  0: 1,
  2: 3,
  3: 1,
  4: 2,
  6: 4,
};

/** The passes of Adam7 interlacing: x and y of the first pixel, and the steps. */
const ADAM7 = [
  [0, 0, 8, 8],
  [4, 0, 8, 8],
  [0, 4, 4, 8],
  [2, 0, 4, 4],
  [0, 2, 2, 4],
  [1, 0, 2, 2],
  [0, 1, 1, 2],
] as const;

/** Refuse `bytes`: a malformed PNG. */
const malformed = (why: string) =>
  new PngImageError('malformed', `The PNG ${why}.`);

/** The media type `bytes` look like, when it is one people upload instead of a PNG. */
function recognisedType(bytes: Buffer): string | undefined {
  if (
    bytes.length >= 3 &&
    bytes[0] === 0xff &&
    bytes[1] === 0xd8 &&
    bytes[2] === 0xff
  ) {
    return 'image/jpeg';
  }
  const head = bytes.subarray(0, 512).toString('latin1');
  if (head.startsWith('GIF87a') || head.startsWith('GIF89a'))
    return 'image/gif';
  if (head.startsWith('RIFF') && head.slice(8, 12) === 'WEBP')
    return 'image/webp';
  if (/^(\uFEFF)?\s*(<\?xml|<svg|<!DOCTYPE svg)/i.test(head))
    return 'image/svg+xml';
  return undefined;
}

/** The bytes of one row of `width` pixels, with the filter byte in front. */
function rowBytes(width: number, bitsPerPixel: number): number {
  return Math.ceil((width * bitsPerPixel) / 8) + 1;
}

/** How many bytes the image data of a picture inflates to: exactly this, or it is malformed. */
export function inflatedLength(
  width: number,
  height: number,
  bitsPerPixel: number,
  interlaced: boolean
): number {
  if (!interlaced) return rowBytes(width, bitsPerPixel) * height;
  let total = 0;
  for (const [x0, y0, dx, dy] of ADAM7) {
    const passWidth = width > x0 ? Math.ceil((width - x0) / dx) : 0;
    const passHeight = height > y0 ? Math.ceil((height - y0) / dy) : 0;
    if (passWidth > 0 && passHeight > 0)
      total += rowBytes(passWidth, bitsPerPixel) * passHeight;
  }
  return total;
}

/** What the structural walk keeps of a PNG. */
interface CheckedPng {
  readonly width: number;
  readonly height: number;
  /** The signature and the chunks pngjs may read, as they were sent. */
  readonly decodable: Buffer;
  /** The concatenated data of the `IDAT` chunks. */
  readonly imageData: Buffer;
  readonly expectedInflatedLength: number;
}

/** A chunk's type as four ASCII letters, or `undefined` when it is not one. */
function chunkType(bytes: Buffer, offset: number): string | undefined {
  for (let i = offset; i < offset + 4; i++) {
    const byte = bytes[i] ?? 0;
    const letter =
      (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a);
    if (!letter) return undefined;
  }
  return bytes.toString('latin1', offset, offset + 4);
}

/**
 * Walk the chunks of `bytes`, checking each before anything is inflated.
 *
 * @throws PngImageError `malformed` or `dimensions`
 */
function checkStructure(bytes: Buffer, rules: PngImageRules): CheckedPng {
  const kept: Buffer[] = [PNG_SIGNATURE];
  const imageData: Buffer[] = [];
  let offset = PNG_SIGNATURE.length;
  let header:
    | {
        width: number;
        height: number;
        colorType: number;
        bitsPerPixel: number;
        interlaced: boolean;
      }
    | undefined;
  let sawPalette = false;
  let sawTransparency = false;
  let idatState: 'before' | 'in' | 'after' = 'before';

  for (;;) {
    if (offset + CHUNK_OVERHEAD > bytes.length)
      throw malformed('ends before its IEND chunk');
    const length = bytes.readUInt32BE(offset);
    const type = chunkType(bytes, offset + 4);
    if (type === undefined)
      throw malformed('has a chunk whose type is not four letters');
    if (length > bytes.length - offset - CHUNK_OVERHEAD) {
      throw malformed(`has a chunk ${type} longer than the file`);
    }
    const dataStart = offset + 8;
    const dataEnd = dataStart + length;
    const crc = bytes.readUInt32BE(dataEnd);
    if (crc32(bytes.subarray(offset + 4, dataEnd)) !== crc) {
      throw malformed(`has a chunk ${type} whose CRC does not match`);
    }
    const chunk = bytes.subarray(offset, dataEnd + 4);
    const data = bytes.subarray(dataStart, dataEnd);
    offset = dataEnd + 4;

    if (header === undefined) {
      if (type !== 'IHDR' || length !== 13)
        throw malformed('does not begin with an IHDR chunk');
      const width = data.readUInt32BE(0);
      const height = data.readUInt32BE(4);
      const depth = data.readUInt8(8);
      const colorType = data.readUInt8(9);
      const compression = data.readUInt8(10);
      const filter = data.readUInt8(11);
      const interlace = data.readUInt8(12);
      const channels = CHANNELS[colorType];
      if (
        width < 1 ||
        height < 1 ||
        width > rules.maxDimension ||
        height > rules.maxDimension
      ) {
        throw new PngImageError(
          'dimensions',
          `The ${rules.noun} is ${width} by ${height} pixels; each side must be 1 to ${rules.maxDimension}.`
        );
      }
      if (
        channels === undefined ||
        !ALLOWED_DEPTHS[colorType]?.includes(depth)
      ) {
        throw malformed(
          `has colour type ${colorType} with bit depth ${depth}, which PNG does not define`
        );
      }
      if (
        compression !== 0 ||
        filter !== 0 ||
        (interlace !== 0 && interlace !== 1)
      ) {
        throw malformed(
          'names a compression, filter or interlace method PNG does not define'
        );
      }
      header = {
        width,
        height,
        colorType,
        bitsPerPixel: depth * channels,
        interlaced: interlace === 1,
      };
      kept.push(chunk);
      continue;
    }

    if (type !== 'IDAT' && idatState === 'in') idatState = 'after';
    switch (type) {
      case 'IHDR':
        throw malformed('has a second IHDR chunk');
      case 'PLTE':
        if (sawPalette || idatState !== 'before')
          throw malformed('has a misplaced PLTE chunk');
        if (header.colorType === 0 || header.colorType === 4) {
          throw malformed('has a palette its colour type does not take');
        }
        if (length === 0 || length % 3 !== 0 || length / 3 > 256) {
          throw malformed('has a PLTE chunk of the wrong length');
        }
        sawPalette = true;
        kept.push(chunk);
        break;
      case 'tRNS':
        if (sawTransparency || idatState !== 'before')
          throw malformed('has a misplaced tRNS chunk');
        if (header.colorType === 4 || header.colorType === 6) {
          throw malformed('has a tRNS chunk its colour type does not take');
        }
        if (header.colorType === 3 && !sawPalette)
          throw malformed('has a tRNS chunk before its PLTE');
        sawTransparency = true;
        kept.push(chunk);
        break;
      case 'IDAT':
        if (idatState === 'after')
          throw malformed('has IDAT chunks that are not consecutive');
        if (header.colorType === 3 && !sawPalette)
          throw malformed('has no PLTE chunk before its IDAT');
        idatState = 'in';
        imageData.push(data);
        kept.push(chunk);
        break;
      case 'IEND': {
        if (length !== 0) throw malformed('has an IEND chunk with data');
        if (imageData.length === 0) throw malformed('has no IDAT chunk');
        kept.push(chunk);
        // Anything after IEND is not read, and never stored.
        return {
          width: header.width,
          height: header.height,
          decodable: Buffer.concat(kept),
          imageData: Buffer.concat(imageData),
          expectedInflatedLength: inflatedLength(
            header.width,
            header.height,
            header.bitsPerPixel,
            header.interlaced
          ),
        };
      }
      default:
        // An ancillary chunk (lower-case first letter) is dropped; a critical
        // one the decoder does not know cannot be.
        if (type.charCodeAt(0) & 0x20) break;
        throw malformed(
          `has the critical chunk ${type}, which it cannot decode`
        );
    }
  }
}

/**
 * Decode an upload's base64.
 *
 * @throws PngImageError `too_large` over {@link PngImageRules.maxUploadBytes}
 */
export function decodePngUpload(base64: string, rules: PngImageRules): Buffer {
  // The decoded length, from the text alone, before a buffer is made.
  const padding = base64.endsWith('==') ? 2 : base64.endsWith('=') ? 1 : 0;
  const decodedLength = Math.floor((base64.length * 3) / 4) - padding;
  if (decodedLength > rules.maxUploadBytes) {
    throw new PngImageError(
      'too_large',
      `The ${rules.noun} is larger than ${rules.maxUploadBytes} bytes.`
    );
  }
  return Buffer.from(base64, 'base64');
}

/**
 * Check an uploaded picture and re-encode it (the steps of this module's
 * comment).
 *
 * @throws PngImageError naming why it is refused
 */
export function reencodePng(bytes: Buffer, rules: PngImageRules): ReencodedPng {
  if (bytes.length > rules.maxUploadBytes) {
    throw new PngImageError(
      'too_large',
      `The ${rules.noun} is larger than ${rules.maxUploadBytes} bytes.`
    );
  }
  if (
    bytes.length < PNG_SIGNATURE.length ||
    !bytes.subarray(0, 8).equals(PNG_SIGNATURE)
  ) {
    const type = recognisedType(bytes);
    throw new PngImageError(
      'unsupported_type',
      type === undefined
        ? `The ${rules.noun} is not a PNG; only image/png is taken.`
        : `The ${rules.noun} is ${type}; only image/png is taken.`
    );
  }
  const checked = checkStructure(bytes, rules);

  let inflated: Buffer;
  try {
    inflated = inflateSync(checked.imageData, {
      maxOutputLength: checked.expectedInflatedLength,
    });
  } catch {
    throw malformed('image data does not inflate to what its dimensions need');
  }
  if (inflated.length !== checked.expectedInflatedLength) {
    throw malformed('image data does not inflate to what its dimensions need');
  }

  let decoded: { width: number; height: number; data: Buffer };
  try {
    decoded = PNG.sync.read(checked.decodable, { checkCRC: true });
  } catch {
    throw malformed('cannot be decoded');
  }
  if (decoded.width !== checked.width || decoded.height !== checked.height) {
    throw malformed('decodes to other dimensions than its IHDR names');
  }

  const out = new PNG({ width: decoded.width, height: decoded.height });
  decoded.data.copy(out.data);
  const image = PNG.sync.write(out, {
    colorType: 6,
    inputColorType: 6,
    bitDepth: 8,
    inputHasAlpha: true,
  });
  if (image.length > rules.maxStoredBytes) {
    throw new PngImageError(
      'stored_too_large',
      `The ${rules.noun} re-encodes to more than ${rules.maxStoredBytes} bytes; use fewer pixels or flatter colours.`
    );
  }
  return {
    mediaType: PNG_MEDIA_TYPE,
    width: decoded.width,
    height: decoded.height,
    image,
    sha256: createHash('sha256').update(image).digest('hex'),
  };
}

/** What the thread's `workerData` is, so that no other thread runs its code. */
export const PNG_THREAD_TAG = 'qauth-png-reencode';

/** A picture for the thread to re-encode. */
export interface PngThreadJob {
  readonly bytes: Uint8Array;
  readonly rules: PngImageRules;
}

/** What the thread answers: the picture, or why it is refused. */
export type PngThreadAnswer =
  | { readonly picture: ReencodedPng }
  | {
      readonly refusal: {
        readonly reason: PngImageRefusal;
        readonly message: string;
      };
    };

if (workerData === PNG_THREAD_TAG) {
  parentPort?.on('message', ({ bytes, rules }: PngThreadJob) => {
    let answer: PngThreadAnswer;
    try {
      answer = { picture: reencodePng(Buffer.from(bytes), rules) };
    } catch (error) {
      if (!(error instanceof PngImageError)) throw error;
      answer = { refusal: { reason: error.reason, message: error.message } };
    }
    parentPort?.postMessage(answer);
  });
}
