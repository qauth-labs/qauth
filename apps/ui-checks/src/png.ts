import { crc32, deflateSync } from 'node:zlib';

/** One chunk of a PNG: its length, its type, its data and their checksum. */
function chunk(type: string, data: Buffer): Buffer {
  const body = Buffer.concat([Buffer.from(type, 'latin1'), data]);
  const length = Buffer.alloc(4);
  length.writeUInt32BE(data.length);
  const checksum = Buffer.alloc(4);
  checksum.writeUInt32BE(crc32(body));
  return Buffer.concat([length, body, checksum]);
}

/** A PNG of one colour (red, green and blue, 0 to 255), for a test that uploads a picture. */
export function solidPng(
  width: number,
  height: number,
  colour: readonly [number, number, number]
): Buffer {
  const header = Buffer.alloc(13);
  header.writeUInt32BE(width, 0);
  header.writeUInt32BE(height, 4);
  // 8 bits a channel, truecolour; deflate, no filter method but 0, not interlaced.
  header.set([8, 2, 0, 0, 0], 8);
  // Each row: its filter (none), then its pixels.
  const row = Buffer.from([
    0,
    ...Array.from({ length: width }, () => colour).flat(),
  ]);
  return Buffer.concat([
    Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]),
    chunk('IHDR', header),
    chunk(
      'IDAT',
      deflateSync(Buffer.concat(Array.from({ length: height }, () => row)))
    ),
    chunk('IEND', Buffer.alloc(0)),
  ]);
}
