import { describe, expect, it } from 'vitest';

import {
  CHALLENGE_FRAME_PATH,
  challengeFrameDocument,
  challengeFrameUrl,
  isHostedChallengeProvider,
} from './challenge-frame';

describe('the hosted challenge’s frame (#1021)', () => {
  it('is one path of the challenge host', () => {
    expect(CHALLENGE_FRAME_PATH).toBe('/ui/challenge/');
    expect(challengeFrameUrl('https://challenge.example')).toBe(
      'https://challenge.example/ui/challenge/'
    );
  });

  it('renders Turnstile and hCaptcha, by the names the auth server gives them, and no other', () => {
    expect(isHostedChallengeProvider('turnstile')).toBe(true);
    expect(isHostedChallengeProvider('hcaptcha')).toBe(true);
    for (const name of [
      'example',
      'Turnstile',
      'recaptcha',
      'constructor',
      '',
    ]) {
      expect(isHostedChallengeProvider(name), name).toBe(false);
    }
  });

  it('is an empty document with its script, no inline script or style, in the locale', () => {
    const html = challengeFrameDocument(
      'en-XA',
      '/ui/assets/challenge-frame-Fr4m3abc.js'
    );
    expect(html).toBe(
      '<!DOCTYPE html><html lang="en-XA"><head><meta charset="utf-8">' +
        '<meta name="color-scheme" content="light dark"><meta name="robots" content="noindex">' +
        '<title>Bot challenge</title>' +
        '<script src="/ui/assets/challenge-frame-Fr4m3abc.js" defer></script></head>' +
        '<body><div data-challenge-widget></div></body></html>'
    );
    expect(challengeFrameDocument('"><x', '/a"b')).toContain(
      'lang="&quot;&gt;&lt;x"'
    );
    expect(challengeFrameDocument('en', '/a"b')).toContain('src="/a&quot;b"');
  });
});
