import { describe, expect, it } from 'vitest';

describe('the browser tests’ page', () => {
  it('reaches its own origin and no other host', async () => {
    await expect(
      fetch(import.meta.url).then((response) => response.ok)
    ).resolves.toBe(true);
    await expect(
      fetch('https://example.com/', { mode: 'no-cors' })
    ).rejects.toThrow(TypeError);
  });
});
