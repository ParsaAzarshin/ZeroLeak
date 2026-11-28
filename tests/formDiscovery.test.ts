import { describe, expect, it } from 'vitest';
import { discoverForms, getElementSelector } from '@core/formDiscovery';

function parseHtmlDocument(html: string): Document {
  return new DOMParser().parseFromString(html, 'text/html');
}

describe('formDiscovery', () => {
  it('discovers forms, normalizes methods, redacts password values, and parses attributes', () => {
    const doc = parseHtmlDocument(`
      <main>
        <form id="login-form" method="post" action="/api/login">
          <input id="email" name="email" type="email" value="dev@example.local" required maxlength="120" autocomplete="username" />
          <input id="pass" name="password" type="password" value="super-secret-123" required />
          <input type="hidden" name="_csrf" value="abc123" />
          <button type="submit">Login</button>
        </form>
        <form name="search-form">
          <input name="q" type="text" pattern="[a-z]+" />
          <textarea name="notes"></textarea>
          <select name="category"><option value="a">A</option></select>
        </form>
      </main>
    `);

    const result = discoverForms(doc, 'http://localhost:3000/login');

    expect(result.forms).toHaveLength(2);
    expect(result.orphanSensitiveInputCount).toBe(0);

    const loginForm = result.forms[0];
    expect(loginForm.domId).toBe('login-form');
    expect(loginForm.selector).toBe('#login-form');
    expect(loginForm.method).toBe('POST');
    expect(loginForm.resolvedAction).toBe('http://localhost:3000/api/login');
    expect(loginForm.actionValidation.validLocalhost).toBe(true);
    expect(loginForm.fields).toHaveLength(3);
    expect(loginForm.fields[0]).toMatchObject({
      type: 'email',
      name: 'email',
      required: true,
      maxLength: 120,
      autocomplete: 'username',
      valuePreview: 'dev@example.local',
    });
    expect(loginForm.fields[1]).toMatchObject({
      type: 'password',
      name: 'password',
      valuePreview: '[REDACTED]',
      maxLength: null,
    });

    const searchForm = result.forms[1];
    expect(searchForm.method).toBe('GET');
    expect(searchForm.resolvedAction).toBe('http://localhost:3000/login');
    expect(searchForm.fields.map((f) => f.tagName)).toEqual(['input', 'textarea', 'select']);
  });

  it('flags external form actions as invalid localhost targets', () => {
    const doc = parseHtmlDocument(`
      <form action="https://attacker.example/collect" method="post">
        <input name="token" type="text" />
      </form>
    `);

    const result = discoverForms(doc, 'http://localhost:5173/checkout');
    expect(result.forms[0].actionValidation).toEqual({
      validLocalhost: false,
      resolvedUrl: 'https://attacker.example/collect',
      reason: 'EXTERNAL_HOST',
    });
  });

  it('counts sensitive password/file inputs placed outside any <form>', () => {
    const doc = parseHtmlDocument(`
      <div>
        <input type="password" />
        <input type="file" />
      </div>
    `);

    const result = discoverForms(doc, 'http://127.0.0.1:8080/');
    expect(result.forms.filter((f) => !f.isImplicitForm)).toHaveLength(0);
    expect(result.forms).toHaveLength(1);
    expect(result.forms[0].isImplicitForm).toBe(true);
    expect(result.orphanSensitiveInputCount).toBe(2);
  });

  it('generates unique nth-of-type CSS selectors for forms without IDs', () => {
    const doc = parseHtmlDocument(`
      <section>
        <form><input name="a" /></form>
        <form><input name="b" /></form>
      </section>
    `);

    const forms = doc.querySelectorAll('form');
    const firstSelector = getElementSelector(forms[0]);
    const secondSelector = getElementSelector(forms[1]);

    expect(firstSelector).not.toBe(secondSelector);
    expect(doc.querySelector(firstSelector)).toBe(forms[0]);
    expect(doc.querySelector(secondSelector)).toBe(forms[1]);
  });

  it('discovers implicit SPA modal forms that omit the <form> tag', () => {
    const doc = parseHtmlDocument(`
      <main>
        <div role="dialog" aria-modal="true" id="add-task-modal">
          <h2>Add new task</h2>
          <input type="text" placeholder="Task title" />
          <input type="date" />
          <textarea placeholder="Notes"></textarea>
          <button type="button">Save</button>
          <button type="button">Cancel</button>
        </div>
      </main>
    `);

    const result = discoverForms(doc, 'http://localhost:5173/');
    expect(result.forms).toHaveLength(1);
    expect(result.forms[0]).toMatchObject({
      id: 'implicit-form-0',
      isImplicitForm: true,
      method: 'IMPLICIT',
      selector: '#add-task-modal',
    });
    expect(result.forms[0].fields).toHaveLength(3);
    expect(result.forms[0].fields.map((f) => f.type)).toEqual(['text', 'date', 'textarea']);
  });
});
