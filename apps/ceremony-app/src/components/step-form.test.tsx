import { renderToStaticMarkup } from 'react-dom/server';
import { describe, expect, it } from 'vitest';

import { INTERACTION_ID } from '../testing/render';
import { CancelForm, StepForm } from './step-form';

const interaction = {
  step: 'urn:qauth:ia:password:v1-rc.0',
  csrf: 'csrf"<value>',
};

describe('a step’s form', () => {
  it('posts the answer to the auth server as a plain form, with the step and its CSRF value', () => {
    const html = renderToStaticMarkup(
      <StepForm
        interactionId={INTERACTION_ID}
        interaction={interaction}
        aria-label="x"
      >
        <button type="submit" />
      </StepForm>
    );
    expect(html).toBe(
      `<form aria-label="x" action="/interaction/v1-rc.0/${INTERACTION_ID}/answer" encType="application/x-www-form-urlencoded" method="post">` +
        '<input type="hidden" name="type" value="urn:qauth:ia:password:v1-rc.0"/>' +
        '<input type="hidden" name="csrf" value="csrf&quot;&lt;value&gt;"/>' +
        '<button type="submit"></button></form>'
    );
  });

  it('keeps its method, action and encoding whatever props it is given', () => {
    const props = {
      method: 'get',
      action: 'https://attacker.example/',
      encType: 'text/plain',
      target: '_blank',
    } as never;
    const html = renderToStaticMarkup(
      <StepForm
        interactionId={INTERACTION_ID}
        interaction={interaction}
        {...(props as object)}
      >
        {null}
      </StepForm>
    );
    expect(html).not.toContain('attacker');
    expect(html).not.toContain('text/plain');
    expect(html).toContain('method="post"');
  });
});

describe('the cancel form', () => {
  it('posts the cancel with the CSRF value alone', () => {
    const html = renderToStaticMarkup(
      <CancelForm interactionId={INTERACTION_ID} interaction={interaction}>
        <button type="submit" />
      </CancelForm>
    );
    expect(html).toBe(
      `<form action="/interaction/v1-rc.0/${INTERACTION_ID}/cancel" encType="application/x-www-form-urlencoded" method="post">` +
        '<input type="hidden" name="csrf" value="csrf&quot;&lt;value&gt;"/>' +
        '<button type="submit"></button></form>'
    );
  });
});
