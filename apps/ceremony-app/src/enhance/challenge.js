// The bot challenge's script: see scripts.ts. Shipped as written, so kept small.
void (async () => {
  const form = document.querySelector('form[data-pow]');
  if (!form) return;
  const status = form.querySelector('[data-challenge-status]');
  const { pow, difficulty } = form.dataset;
  // The leading zero bits of a SHA-256 digest, its first byte first.
  const zeros = (digest) => {
    let bits = 0;
    for (const byte of new Uint8Array(digest)) {
      if (byte) return bits + Math.clz32(byte) - 24;
      bits += 8;
    }
    return bits;
  };
  status.hidden = false;
  try {
    const bytes = (nonce) => new TextEncoder().encode(`${pow}:${nonce}`);
    // Nonces 0, 1, 2 and so on, 256 at a time: the first whose digest has enough zero bits.
    for (let start = 0; ; start += 256) {
      const nonces = Array.from({ length: 256 }, (_, i) => String(start + i));
      const digests = await Promise.all(
        nonces.map((nonce) => crypto.subtle.digest('SHA-256', bytes(nonce)))
      );
      const found = digests.findIndex((digest) => zeros(digest) >= +difficulty);
      if (found >= 0) {
        form.elements.namedItem('captcha_token').value = nonces[found];
        break;
      }
    }
    status.textContent = status.dataset.done;
    form.querySelector('[type=submit]').disabled = false;
  } catch {
    // No Web Crypto, or another failure: the error state, and Continue stays disabled.
    status.hidden = true;
    document.querySelector('[data-challenge-broken]').hidden = false;
  }
})();
