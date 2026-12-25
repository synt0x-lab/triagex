// ESLint rules that forbid raw HTML sinks. Report content and user text
// must reach the DOM only through React's escaping; there is no sanitizer to fall back
// on. Shared by eslint.config.js and eslint.html-sinks.test.js, which proves that each
// rule fires.

const message =
  'Raw HTML sinks are forbidden: render text through React. ' +
  'If this is ever unavoidable, it needs a sanitizer, a review and a test with hostile input.';

/** @type {import('eslint').Linter.RulesRecord} */
export const htmlSinkRules = {
  'no-restricted-syntax': [
    'error',
    { selector: "JSXAttribute[name.name='dangerouslySetInnerHTML']", message },
    { selector: "Property[key.name='dangerouslySetInnerHTML']", message },
  ],
  'no-restricted-properties': [
    'error',
    { property: 'innerHTML', message },
    { property: 'outerHTML', message },
    { property: 'insertAdjacentHTML', message },
    { property: 'createContextualFragment', message },
    { object: 'document', property: 'write', message },
    { object: 'document', property: 'writeln', message },
  ],
};
