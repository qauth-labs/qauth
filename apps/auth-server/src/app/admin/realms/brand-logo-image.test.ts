import { createHash } from 'node:crypto';
import { deflateSync } from 'node:zlib';

import { PNG } from 'pngjs';
import { describe, expect, it } from 'vitest';

import {
  buildPng,
  chunkTypes,
  ihdr,
  OTHER_FORMATS,
  PNG_SIGNATURE,
  pngChunk,
  rgbaPng,
  textChunk,
} from '../../../testing/png-fixtures';
import {
  inflatedLength,
  PngImageError,
  type PngImageRefusal,
} from '../images/png-upload';
import {
  BRAND_LOGO_MAX_UPLOAD_BYTES,
  decodeLogoUpload,
  reencodeLogo,
} from './brand-logo-image';

/**
 * The check and re-encoding of an uploaded brand logo (#695): what is
 * refused, and that what is stored is a new PNG of the same pixels and
 * nothing else. The route's answers and the stored row are held against real
 * containers in `admin-brand-logos.integration.test.ts`.
 */

/** Why `bytes` are refused, or `undefined` when they are not. */
function refusalOf(
  bytes: Buffer
): { reason: PngImageRefusal; message: string } | undefined {
  try {
    reencodeLogo(bytes);
    return undefined;
  } catch (error) {
    if (error instanceof PngImageError)
      return { reason: error.reason, message: error.message };
    throw error;
  }
}

/** The RGBA pixels of a PNG, as pngjs decodes them. */
const pixelsOf = (png: Buffer) => {
  const decoded = PNG.sync.read(png);
  return {
    width: decoded.width,
    height: decoded.height,
    data: Buffer.from(decoded.data),
  };
};

describe('the type of an uploaded logo (#695)', () => {
  it.each(Object.entries(OTHER_FORMATS))(
    'refuses %s, naming it',
    (type, bytes) => {
      expect(refusalOf(bytes)).toEqual({
        reason: 'unsupported_type',
        message: `The logo is ${type}; only image/png is taken.`,
      });
    }
  );

  it('refuses anything else that is not a PNG, and an empty upload', () => {
    expect(refusalOf(Buffer.from('hello, world'))?.reason).toBe(
      'unsupported_type'
    );
    expect(refusalOf(Buffer.alloc(0))?.reason).toBe('unsupported_type');
    expect(refusalOf(PNG_SIGNATURE.subarray(0, 7))?.reason).toBe(
      'unsupported_type'
    );
  });
});

describe('the size of an uploaded logo (#695)', () => {
  it('refuses a decoded upload over 256 KiB from its base64 length, before decoding it', () => {
    const over = 'A'.repeat(
      Math.ceil(((BRAND_LOGO_MAX_UPLOAD_BYTES + 1) * 4) / 3) + 4
    );
    expect(() => decodeLogoUpload(over)).toThrow(
      expect.objectContaining({ reason: 'too_large' })
    );
    const exact = Buffer.alloc(BRAND_LOGO_MAX_UPLOAD_BYTES, 7).toString(
      'base64'
    );
    expect(decodeLogoUpload(exact)).toHaveLength(BRAND_LOGO_MAX_UPLOAD_BYTES);
    const oneMore = Buffer.alloc(BRAND_LOGO_MAX_UPLOAD_BYTES + 1, 7).toString(
      'base64'
    );
    expect(() => decodeLogoUpload(oneMore)).toThrow(
      expect.objectContaining({ reason: 'too_large' })
    );
  });

  it('refuses bytes over 256 KiB, even a valid PNG', () => {
    const png = rgbaPng(4, 4, {
      trailing: Buffer.alloc(BRAND_LOGO_MAX_UPLOAD_BYTES),
    });
    expect(refusalOf(png)?.reason).toBe('too_large');
  });
});

describe('the structure of an uploaded PNG (#695)', () => {
  it('refuses a truncated file', () => {
    const png = rgbaPng(8, 8);
    for (const length of [8, 20, 33, png.length - 13, png.length - 1]) {
      expect(refusalOf(png.subarray(0, length))?.reason, String(length)).toBe(
        'malformed'
      );
    }
  });

  it('refuses a chunk whose CRC does not match', () => {
    const png = Buffer.from(rgbaPng(8, 8));
    // The last byte of the IDAT chunk's CRC, just before IEND's 12 bytes.
    png.writeUInt8(png.readUInt8(png.length - 13) ^ 0xff, png.length - 13);
    expect(refusalOf(png)).toEqual({
      reason: 'malformed',
      message: 'The PNG has a chunk IDAT whose CRC does not match.',
    });
  });

  it('refuses a file whose first chunk is not IHDR', () => {
    const png = Buffer.concat([
      PNG_SIGNATURE,
      textChunk('Comment', 'x'),
      rgbaPng(1, 1).subarray(8),
    ]);
    expect(refusalOf(png)?.reason).toBe('malformed');
  });

  it.each([
    [4096, 4096],
    [2049, 1],
    [1, 2049],
    [0, 10],
    [10, 0],
  ])(
    'refuses %i by %i pixels from its IHDR, before inflating a byte',
    (width, height) => {
      // Image data that would not even inflate: the dimensions are refused first.
      const png = Buffer.concat([
        PNG_SIGNATURE,
        ihdr(width, height),
        pngChunk('IDAT', Buffer.from('not zlib')),
        pngChunk('IEND'),
      ]);
      expect(refusalOf(png)?.reason).toBe('dimensions');
    }
  );

  it('refuses a bit depth its colour type does not define', () => {
    const png = Buffer.concat([
      PNG_SIGNATURE,
      ihdr(1, 1, { colorType: 2, depth: 4 }),
      pngChunk('IDAT', deflateSync(Buffer.from([0, 0]))),
      pngChunk('IEND'),
    ]);
    expect(refusalOf(png)?.reason).toBe('malformed');
  });

  it('refuses an unknown critical chunk, and IDAT chunks that are not consecutive', () => {
    const unknown = rgbaPng(2, 2, {
      before: [pngChunk('ABCD', Buffer.from([1]))],
    });
    expect(refusalOf(unknown)?.message).toBe(
      'The PNG has the critical chunk ABCD, which it cannot decode.'
    );
    const filtered = Buffer.from([0, 1, 2, 3, 4]);
    const compressed = deflateSync(filtered);
    const split = Buffer.concat([
      PNG_SIGNATURE,
      ihdr(1, 1),
      pngChunk('IDAT', compressed.subarray(0, 4)),
      textChunk('Comment', 'between'),
      pngChunk('IDAT', compressed.subarray(4)),
      pngChunk('IEND'),
    ]);
    expect(refusalOf(split)?.reason).toBe('malformed');
  });

  it('refuses an indexed picture without a palette, and a missing IEND', () => {
    const noPalette = buildPng({
      width: 1,
      height: 1,
      colorType: 3,
      depth: 8,
      rows: [Buffer.from([0])],
    });
    expect(refusalOf(noPalette)?.reason).toBe('malformed');
    const png = rgbaPng(2, 2);
    expect(refusalOf(png.subarray(0, png.length - 12))?.reason).toBe(
      'malformed'
    );
  });
});

describe('the bounded inflation of an uploaded PNG (#695)', () => {
  it('knows what a picture inflates to, interlaced or not', () => {
    expect(inflatedLength(3, 2, 32, false)).toBe((3 * 4 + 1) * 2);
    expect(inflatedLength(1, 1, 8, true)).toBe(2);
    // An 8 by 8 picture of one byte a pixel: the seven passes are 1×1, 1×1,
    // 2×1, 2×2, 4×2, 4×4 and 8×4 pixels.
    expect(inflatedLength(8, 8, 8, true)).toBe(2 + 2 + 3 + 6 + 10 + 20 + 36);
  });

  it.each([0, 1])(
    'refuses image data that inflates past its dimensions (interlace %i): a decompression bomb',
    (interlace) => {
      const width = 2048;
      const height = 2048;
      const expected = inflatedLength(width, height, 32, interlace === 1);
      const bomb = deflateSync(Buffer.alloc(expected * 4), { level: 9 });
      expect(bomb.length).toBeLessThan(BRAND_LOGO_MAX_UPLOAD_BYTES);
      const png = Buffer.concat([
        PNG_SIGNATURE,
        ihdr(width, height, { interlace }),
        pngChunk('IDAT', bomb),
        pngChunk('IEND'),
      ]);
      expect(refusalOf(png)).toEqual({
        reason: 'malformed',
        message:
          'The PNG image data does not inflate to what its dimensions need.',
      });
    }
  );

  it('refuses image data short of its dimensions', () => {
    const png = Buffer.concat([
      PNG_SIGNATURE,
      ihdr(4, 4),
      pngChunk('IDAT', deflateSync(Buffer.alloc(10))),
      pngChunk('IEND'),
    ]);
    expect(refusalOf(png)?.reason).toBe('malformed');
  });
});

describe('the re-encoding of an uploaded PNG (#695)', () => {
  it('stores a new 8-bit RGBA PNG of the same pixels, with no ancillary chunk', () => {
    const upload = rgbaPng(16, 9);
    const logo = reencodeLogo(upload);

    expect(logo).toMatchObject({
      mediaType: 'image/png',
      width: 16,
      height: 9,
    });
    expect(chunkTypes(logo.image)).toEqual(['IHDR', 'IDAT', 'IEND']);
    const header = logo.image.subarray(16, 29);
    expect([header[8], header[9], header[12]]).toEqual([8, 6, 0]);
    expect(pixelsOf(logo.image)).toEqual(pixelsOf(upload));
    expect(logo.sha256).toBe(
      createHash('sha256').update(logo.image).digest('hex')
    );
  });

  it('drops a tEXt chunk and the bytes after IEND', () => {
    const marker = 'qauth-marker-5f1c0e2b';
    const upload = rgbaPng(6, 6, {
      before: [
        textChunk('Comment', marker),
        pngChunk('eXIf', Buffer.from('MM\0*exif')),
      ],
      trailing: Buffer.from(`<script>${marker}</script>`, 'latin1'),
    });

    const logo = reencodeLogo(upload);

    expect(chunkTypes(upload)).toContain('tEXt');
    expect(chunkTypes(logo.image)).toEqual(['IHDR', 'IDAT', 'IEND']);
    expect(logo.image.includes(Buffer.from(marker, 'latin1'))).toBe(false);
    expect(logo.image.subarray(-12)).toEqual(pngChunk('IEND'));
    expect(pixelsOf(logo.image)).toEqual(
      pixelsOf(upload.subarray(0, upload.indexOf('IEND') + 8))
    );
  });

  it('re-encodes an indexed picture with its transparency as RGBA of the same pixels', () => {
    const palette = Buffer.from([255, 0, 0, 0, 255, 0, 0, 0, 255]);
    const upload = buildPng({
      width: 3,
      height: 2,
      colorType: 3,
      depth: 8,
      palette,
      transparency: Buffer.from([255, 128]),
      rows: [Buffer.from([0, 1, 2]), Buffer.from([2, 1, 0])],
    });

    const logo = reencodeLogo(upload);

    expect(chunkTypes(logo.image)).toEqual(['IHDR', 'IDAT', 'IEND']);
    expect(pixelsOf(logo.image).data).toEqual(
      Buffer.from([
        255, 0, 0, 255, 0, 255, 0, 128, 0, 0, 255, 255, 0, 0, 255, 255, 0, 255,
        0, 128, 255, 0, 0, 255,
      ])
    );
  });

  it('re-encodes a 1-bit and a 16-bit greyscale picture as RGBA of the same pixels', () => {
    const oneBit = buildPng({
      width: 8,
      height: 1,
      colorType: 0,
      depth: 1,
      rows: [Buffer.from([0b10100000])],
    });
    const fromOneBit = pixelsOf(reencodeLogo(oneBit).image).data;
    expect([...fromOneBit.subarray(0, 12)]).toEqual([
      255, 255, 255, 255, 0, 0, 0, 255, 255, 255, 255, 255,
    ]);

    const sixteen = buildPng({
      width: 2,
      height: 1,
      colorType: 0,
      depth: 16,
      rows: [Buffer.from([0xff, 0xff, 0x00, 0x00])],
    });
    expect([...pixelsOf(reencodeLogo(sixteen).image).data]).toEqual([
      255, 255, 255, 255, 0, 0, 0, 255,
    ]);
  });

  it('decodes an interlaced picture and stores it non-interlaced', () => {
    const upload = Buffer.concat([
      PNG_SIGNATURE,
      ihdr(1, 1, { interlace: 1 }),
      pngChunk('IDAT', deflateSync(Buffer.from([0, 10, 20, 30, 40]))),
      pngChunk('IEND'),
    ]);

    const logo = reencodeLogo(upload);

    expect(logo.image[28]).toBe(0);
    expect([...pixelsOf(logo.image).data]).toEqual([10, 20, 30, 40]);
  });

  it('gives the same upload the same stored bytes and digest', () => {
    const upload = rgbaPng(5, 5);
    expect(reencodeLogo(upload).sha256).toBe(reencodeLogo(upload).sha256);
  });
});
