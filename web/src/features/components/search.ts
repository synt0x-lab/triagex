/** The search of the components page. */
export interface ComponentsSearch {
  q?: string | undefined;
  archived?: boolean | undefined;
}

export function validateComponentsSearch(search: Record<string, unknown>): ComponentsSearch {
  const q = typeof search.q === 'string' && search.q !== '' ? search.q.slice(0, 512) : undefined;
  return { q, archived: search.archived === true ? true : undefined };
}

/** The search of a component's page: one component version, archived versions. */
export interface ComponentSearch {
  version?: string | undefined;
  archived?: boolean | undefined;
}

export function validateComponentSearch(search: Record<string, unknown>): ComponentSearch {
  const version =
    typeof search.version === 'string' && search.version !== ''
      ? search.version.slice(0, 255)
      : undefined;
  return { version, archived: search.archived === true ? true : undefined };
}
