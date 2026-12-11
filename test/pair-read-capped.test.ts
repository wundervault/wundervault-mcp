import { describe, it, expect } from 'vitest';
import { readCapped } from '../src/pair.js';

/** A reply streamed in 16 KB pieces; counts how much the reader pulled. */
function streamed(bytes: number): { resp: Response; pulled: () => number } {
  let sent = 0;
  const body = new ReadableStream<Uint8Array>({
    pull(c) {
      if (sent >= bytes) { c.close(); return; }
      const n = Math.min(16 * 1024, bytes - sent);
      sent += n;
      c.enqueue(new Uint8Array(n).fill(0x61));
    },
  });
  return { resp: new Response(body), pulled: () => sent };
}

describe('readCapped (owner-key review r1 B2)', () => {
  it('returns a normal reply whole', async () => {
    expect(await readCapped(new Response('{"ok":true}'), 'u')).toBe('{"ok":true}');
  });

  it('accepts a reply of exactly the cap', async () => {
    const { resp } = streamed(256 * 1024);
    expect((await readCapped(resp, 'u')).length).toBe(256 * 1024);
  });

  it('refuses a larger reply and stops reading it', async () => {
    const { resp, pulled } = streamed(50 * 1024 * 1024);
    await expect(readCapped(resp, 'https://x')).rejects.toThrow(/larger than 256 KB/);
    // It stopped near the cap instead of pulling all 50 MB.
    expect(pulled()).toBeLessThan(512 * 1024);
  });

  it('an empty body is empty text', async () => {
    expect(await readCapped(new Response(null), 'u')).toBe('');
  });
});
