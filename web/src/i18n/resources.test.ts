import { describe, expect, it } from 'vitest';

import { fallbackLanguage, resources, supportedLanguages } from './resources';

type Tree = Readonly<Record<string, unknown>>;

/** Flattens nested translations into [dotted.key, value] pairs. */
function leaves(tree: Tree, prefix = ''): [string, unknown][] {
  return Object.entries(tree).flatMap(([key, value]): [string, unknown][] =>
    typeof value === 'object' && value !== null
      ? leaves(value as Tree, `${prefix}${key}.`)
      : [[`${prefix}${key}`, value]],
  );
}

const keysOf = (tree: Tree) =>
  leaves(tree)
    .map(([key]) => key)
    .sort();

describe('translations', () => {
  const reference = keysOf(resources[fallbackLanguage]);

  it.each(supportedLanguages.filter((l) => l !== fallbackLanguage))(
    '%s has exactly the keys of the source language',
    (language) => {
      expect(keysOf(resources[language])).toEqual(reference);
    },
  );

  it.each(supportedLanguages)('%s has only non-empty strings', (language) => {
    const invalid = leaves(resources[language]).filter(
      ([, value]) => typeof value !== 'string' || value.trim() === '',
    );
    expect(invalid).toEqual([]);
  });
});
