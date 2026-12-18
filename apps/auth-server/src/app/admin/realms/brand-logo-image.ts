import { createHash } from 'node:crypto';
import { crc32, inflateSync } from 'node:zlib';

import { PNG } from 'pngjs';

/**
 * THE CHECK AND RE-ENCODING OF AN UPLOADED BRAND LOGO (#695, the theme tier of
 * ADR-019 Decision 5). An admin uploads a logo as a base64 PNG; the server
 * keeps only a PNG it wrote itself, so what the ceremony app and the mails
 * serve later carries nothing the uploader put beside the pixels.
 *
 * In order, each step before the next costs more:
 *
 * 1. **Size.** The decoded upload is at most {@link BRAND_LOGO_MAX_UPLOAD_BYTES}
 *    (256 KiB), or it is refused unread.
 * 2. **Type.** PNG only: the PNG signature, else refused, naming a JPEG, GIF,
 *    WebP or SVG it recognises. No other format is decoded at all.
 * 3. **Structure, before any inflation.** The first chunk is a well-formed
 *    `IHDR` whose width and height are 1 to {@link BRAND_LOGO_MAX_DIMENSION}
 *    (the Interaction API's `Asset` bounds), with a known bit depth and colour
 *    type; every chunk is whole and its CRC holds; an unknown critical chunk
 *    is refused; the stream ends with `IEND`. A picture that claims more
 *    pixels than the bound is refused here, before a byte is inflated.
 * 4. **Inflation, bounded.** The image data is inflated with a ceiling of
 *    exactly what its dimensions need, so a decompression bomb stops at that
 *    ceiling and is refused. pngjs bounds its own inflation only for a
 *    non-interlaced image (`lib/parser-sync.js`), so this step bounds both.
 * 5. **Decoding.** pngjs decodes only the critical chunks and `tRNS` (which
 *    changes the pixels), copied from the checked stream: every other
 *    ancillary chunk (text, EXIF, ICC, gamma, time) and anything after
 *    `IEND` never reaches it.
 * 6. **Re-encoding.** The pixels are written as a new PNG, 8-bit RGBA,
 *    non-interlaced, with no ancillary chunk; one over
 *    {@link BRAND_LOGO_MAX_STORED_BYTES} (1 MiB) is refused.
 *
 * Pure and synchronous: the caller decides what a refusal answers.
 */

/** The most bytes an uploaded logo may have once its base64 is decoded. */
export const BRAND_LOGO_MAX_UPLOAD_BYTES = 256 * 1024;

/** The largest width or height of a logo, in pixels, as the Interaction API's `Asset` bounds it. */
export const BRAND_LOGO_MAX_DIMENSION = 2048;

/** The most bytes a re-encoded logo may have; the database's CHECK holds the same. */
export const BRAND_LOGO_MAX_STORED_BYTES = 1024 * 1024;

/** The media type of every stored logo. */
export const BRAND_LOGO_MEDIA_TYPE = 'image/png';

/** Why an upload is refused. */
export type BrandLogoRefusal =
  /** The decoded upload is over {@link BRAND_LOGO_MAX_UPLOAD_BYTES}. */
  | 'too_large'
  /** It is not a PNG. */
  | 'unsupported_type'
  /** It is a PNG that does not parse, or whose CRCs or image data are wrong. */
  | 'malformed'
  /** Its width or height is outside 1 to {@link BRAND_LOGO_MAX_DIMENSION}. */
  | 'dimensions'
  /** The re-encoded PNG is over {@link BRAND_LOGO_MAX_STORED_BYTES}. */
  | 'stored_too_large';

/** An upload the check refuses: its reason, and a message that names no byte of it. */
export class BrandLogoImageError extends Error {
  override readonly name = 'BrandLogoImageError';

  constructor(
    readonly reason: BrandLogoRefusal,
    message: string
  ) {
    super(message);
  }
}

/** A logo as the server stores it. */
export interface ReencodedLogo {
  readonly mediaType: typeof BRAND_LOGO_MEDIA_TYPE;
  readonly width: number;
  readonly height: number;
  /** The re-encoded PNG. */
  readonly image: Buffer;
  /** The lower-case hex SHA-256 of {@link image}. */
  readonly sha256: string;
}

const PNG_SIGNATURE = Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);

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
const CHANNELS: Readonly<Record<number, number>> = { 0: 1, 2: 3, 3: 1, 4: 2, 6: 4 };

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
const malformed = (why: string) => new BrandLogoImageError('malformed', `The PNG ${why}.`);

/** The media type `bytes` look like, when it is one people upload instead of a PNG. */
function recognisedType(bytes: Buffer): string | undefined {
  if (bytes.length >= 3 && bytes[0] === 0xff && bytes[1] === 0xd8 && bytes[2] === 0xff) {
    return 'image/jpeg';
  }
  const head = bytes.subarray(0, 512).toString('latin1');
  if (head.startsWith('GIF87a') || head.startsWith('GIF89a')) return 'image/gif';
  if (head.startsWith('RIFF') && head.slice(8, 12) === 'WEBP') return 'image/webp';
  if (/^(\uFEFF)?\s*(<\?xml|<svg|<!DOCTYPE svg)/i.test(head)) return 'image/svg+xml';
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
    if (passWidth > 0 && passHeight > 0) total += rowBytes(passWidth, bitsPerPixel) * passHeight;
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
    const byte = bytes[i];
    const letter = (byte >= 0x41 && byte <= 0x5a) || (byte >= 0x61 && byte <= 0x7a);
    if (!letter) return undefined;
  }
  return bytes.toString('latin1', offset, offset + 4);
}

/**
 * Walk the chunks of `bytes`, checking each before anything is inflated.
 *
 * @throws BrandLogoImageError `malformed` or `dimensions`
 */
function checkStructure(bytes: Buffer): CheckedPng {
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
    if (offset + CHUNK_OVERHEAD > bytes.length) throw malformed('ends before its IEND chunk');
    const length = bytes.readUInt32BE(offset);
    const type = chunkType(bytes, offset + 4);
    if (type === undefined) throw malformed('has a chunk whose type is not four letters');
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
      if (type !== 'IHDR' || length !== 13) throw malformed('does not begin with an IHDR chunk');
      const width = data.readUInt32BE(0);
      const height = data.readUInt32BE(4);
      const [depth, colorType, compression, filter, interlace] = data.subarray(8, 13);
      if (
        width < 1 ||
        height < 1 ||
        width > BRAND_LOGO_MAX_DIMENSION ||
        height > BRAND_LOGO_MAX_DIMENSION
      ) {
        throw new BrandLogoImageError(
          'dimensions',
          `The logo is ${width} by ${height} pixels; each side must be 1 to ${BRAND_LOGO_MAX_DIMENSION}.`
        );
      }
      if (!ALLOWED_DEPTHS[colorType]?.includes(depth)) {
        throw malformed(
          `has colour type ${colorType} with bit depth ${depth}, which PNG does not define`
        );
      }
      if (compression !== 0 || filter !== 0 || (interlace !== 0 && interlace !== 1)) {
        throw malformed('names a compression, filter or interlace method PNG does not define');
      }
      header = {
        width,
        height,
        colorType,
        bitsPerPixel: depth * CHANNELS[colorType],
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
        if (sawPalette || idatState !== 'before') throw malformed('has a misplaced PLTE chunk');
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
        if (idatState === 'after') throw malformed('has IDAT chunks that are not consecutive');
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
        throw malformed(`has the critical chunk ${type}, which it cannot decode`);
    }
  }
}

/**
 * Decode an upload's base64.
 *
 * @throws BrandLogoImageError `too_large` over {@link BRAND_LOGO_MAX_UPLOAD_BYTES}
 */
export function decodeLogoUpload(base64: string): Buffer {
  // The decoded length, from the text alone, before a buffer is made.
  const padding = base64.endsWith('==') ? 2 : base64.endsWith('=') ? 1 : 0;
  const decodedLength = Math.floor((base64.length * 3) / 4) - padding;
  if (decodedLength > BRAND_LOGO_MAX_UPLOAD_BYTES) {
    throw new BrandLogoImageError(
      'too_large',
      `The logo is larger than ${BRAND_LOGO_MAX_UPLOAD_BYTES} bytes.`
    );
  }
  return Buffer.from(base64, 'base64');
}

/**
 * Check an uploaded logo and re-encode it (the steps of this module's
 * comment).
 *
 * @throws BrandLogoImageError naming why it is refused
 */
export function reencodeLogo(bytes: Buffer): ReencodedLogo {
  if (bytes.length > BRAND_LOGO_MAX_UPLOAD_BYTES) {
    throw new BrandLogoImageError(
      'too_large',
      `The logo is larger than ${BRAND_LOGO_MAX_UPLOAD_BYTES} bytes.`
    );
  }
  if (bytes.length < PNG_SIGNATURE.length || !bytes.subarray(0, 8).equals(PNG_SIGNATURE)) {
    const type = recognisedType(bytes);
    throw new BrandLogoImageError(
      'unsupported_type',
      type === undefined
        ? 'The logo is not a PNG; only image/png is taken.'
        : `The logo is ${type}; only image/png is taken.`
    );
  }
  const checked = checkStructure(bytes);

  let inflated: Buffer;
  try {
    inflated = inflateSync(checked.imageData, { maxOutputLength: checked.expectedInflatedLength });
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
  if (image.length > BRAND_LOGO_MAX_STORED_BYTES) {
    throw new BrandLogoImageError(
      'stored_too_large',
      `The logo re-encodes to more than ${BRAND_LOGO_MAX_STORED_BYTES} bytes; use fewer pixels or flatter colours.`
    );
  }
  return {
    mediaType: BRAND_LOGO_MEDIA_TYPE,
    width: decoded.width,
    height: decoded.height,
    image,
    sha256: createHash('sha256').update(image).digest('hex'),
  };
}
