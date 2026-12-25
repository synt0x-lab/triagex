// Planted violations: every raw HTML sink must be reported by the rules
// that eslint.config.js applies to the application code, and ordinary code must pass.

import { ESLint, Linter } from 'eslint';
import tseslint from 'typescript-eslint';
import { describe, expect, it } from 'vitest';

import { htmlSinkRules } from './eslint.html-sinks.js';

function lint(code) {
  const linter = new Linter({ configType: 'flat' });
  return linter.verify(
    code,
    [
      {
        files: ['**/*.tsx'],
        languageOptions: {
          parser: tseslint.parser,
          parserOptions: { ecmaFeatures: { jsx: true } },
        },
        rules: htmlSinkRules,
      },
    ],
    'planted.tsx',
  );
}

describe('raw HTML sink rules', () => {
  const planted = {
    'JSX attribute': 'export const A = () => <div dangerouslySetInnerHTML={{ __html: x }} />;',
    'props object': 'export const p = { dangerouslySetInnerHTML: { __html: x } };',
    innerHTML: 'el.innerHTML = x;',
    outerHTML: 'el.outerHTML = x;',
    insertAdjacentHTML: "el.insertAdjacentHTML('beforeend', x);",
    createContextualFragment: 'document.createRange().createContextualFragment(x);',
    'document.write': 'document.write(x);',
    'document.writeln': 'document.writeln(x);',
  };

  for (const [name, code] of Object.entries(planted)) {
    it(`reports ${name}`, () => {
      const messages = lint(code);
      expect(messages.map((m) => m.ruleId)).toEqual(
        expect.arrayContaining([expect.stringMatching(/^no-restricted-(syntax|properties)$/)]),
      );
      expect(messages.every((m) => m.message.includes('Raw HTML sinks are forbidden'))).toBe(true);
    });
  }

  it('accepts text rendering', () => {
    expect(lint('export const A = () => <p>{x}</p>; el.textContent = x;')).toEqual([]);
  });

  // The resolved configuration of real application files, so that a later config
  // block overriding or switching off the rules is caught as well.
  for (const file of ['src/main.tsx', 'src/api/client.ts']) {
    it(`is applied to ${file} by eslint.config.js`, async () => {
      const resolved = await new ESLint({ cwd: import.meta.dirname }).calculateConfigForFile(file);
      for (const [rule, [, ...options]] of Object.entries(htmlSinkRules)) {
        expect(resolved.rules[rule]).toEqual([2, ...options]);
      }
    });
  }
});
