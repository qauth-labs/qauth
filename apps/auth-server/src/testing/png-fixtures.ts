import { crc32, deflateSync } from 'node:zlib';

/**
 * PNG files built byte by byte for the brand logo tests (#695): a picture of
 * any colour type and bit depth, with the chunks a test puts beside its
 * pixels (text, a bad CRC, data after `IEND`), so each check of the upload
 * meets exactly the file it is about.
 */

export const PNG_SIGNATURE = Buffer.from([
  0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a,
]);

/** One chunk: its length, type, data and CRC. */
export function pngChunk(type: string, data: Buffer = Buffer.alloc(0)): Buffer {
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const crc = Buffer.alloc(4);
  crc.writeUInt32BE(crc32(body));
  return Buffer.concat([length, body, crc]);
}

/** An `IHDR` chunk. */
export function ihdr(
  width: number,
  height: number,
  {
    depth = 8,
    colorType = 6,
    interlace = 0,
  }: { depth?: number; colorType?: number; interlace?: number } = {}
): Buffer {
  const data = Buffer.alloc(13);
  data.writeUInt32BE(width, 0);
  data.writeUInt32BE(height, 4);
  data[8] = depth;
  data[9] = colorType;
  data[10] = 0;
  data[11] = 0;
  data[12] = interlace;
  return pngChunk('IHDR', data);
}

/** The options of {@link buildPng}. */
export interface PngFixture {
  readonly width: number;
  readonly height: number;
  readonly depth?: number;
  readonly colorType?: number;
  /** Each row's packed samples, without its filter byte. */
  readonly rows: readonly Buffer[];
  /** A `PLTE` chunk's data, for an indexed picture. */
  readonly palette?: Buffer;
  /** A `tRNS` chunk's data. */
  readonly transparency?: Buffer;
  /** Chunks placed after `IHDR`, before the image data. */
  readonly before?: readonly Buffer[];
  /** Bytes after `IEND`. */
  readonly trailing?: Buffer;
}

/** A non-interlaced PNG of `rows`, each with filter type 0. */
export function buildPng(fixture: PngFixture): Buffer {
  const filtered = Buffer.concat(
    fixture.rows.map((row) => Buffer.concat([Buffer.from([0]), row]))
  );
  return Buffer.concat([
    PNG_SIGNATURE,
    ihdr(fixture.width, fixture.height, {
      depth: fixture.depth,
      colorType: fixture.colorType,
    }),
    ...(fixture.before ?? []),
    ...(fixture.palette ? [pngChunk('PLTE', fixture.palette)] : []),
    ...(fixture.transparency ? [pngChunk('tRNS', fixture.transparency)] : []),
    pngChunk('IDAT', deflateSync(filtered)),
    pngChunk('IEND'),
    ...(fixture.trailing ? [fixture.trailing] : []),
  ]);
}

/** An 8-bit RGBA picture of `width` by `height`, each pixel a colour of its place. */
export function rgbaPng(
  width: number,
  height: number,
  extra: Partial<PngFixture> = {}
): Buffer {
  const rows: Buffer[] = [];
  for (let y = 0; y < height; y++) {
    const row = Buffer.alloc(width * 4);
    for (let x = 0; x < width; x++) {
      row[x * 4] = (x * 37) & 0xff;
      row[x * 4 + 1] = (y * 59) & 0xff;
      row[x * 4 + 2] = ((x + y) * 11) & 0xff;
      row[x * 4 + 3] = 0x80 + ((x * y) & 0x7f);
    }
    rows.push(row);
  }
  return buildPng({ width, height, colorType: 6, depth: 8, rows, ...extra });
}

/** A `tEXt` chunk: a keyword, a NUL and its text. */
export function textChunk(keyword: string, text: string): Buffer {
  return pngChunk(
    'tEXt',
    Buffer.concat([
      Buffer.from(keyword, 'latin1'),
      Buffer.from([0]),
      Buffer.from(text, 'latin1'),
    ])
  );
}

/** The chunk types of a PNG, in order, up to `IEND`. */
export function chunkTypes(png: Buffer): string[] {
  const types: string[] = [];
  let offset = PNG_SIGNATURE.length;
  while (offset + 12 <= png.length) {
    const length = png.readUInt32BE(offset);
    const type = png.toString('latin1', offset + 4, offset + 8);
    types.push(type);
    offset += 12 + length;
    if (type === 'IEND') break;
  }
  return types;
}

/** The first bytes of other image formats, as an upload of one begins. */
export const OTHER_FORMATS = {
  'image/jpeg': Buffer.from([
    0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46, 0x00, 0x01,
  ]),
  'image/gif': Buffer.concat([
    Buffer.from('GIF89a', 'latin1'),
    Buffer.from([1, 0, 1, 0, 0, 0, 0]),
  ]),
  'image/webp': Buffer.concat([
    Buffer.from('RIFF', 'latin1'),
    Buffer.from([0x1a, 0, 0, 0]),
    Buffer.from('WEBPVP8 ', 'latin1'),
  ]),
  'image/svg+xml': Buffer.from(
    '<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><script>alert(1)</script></svg>',
    'utf8'
  ),
} as const;
