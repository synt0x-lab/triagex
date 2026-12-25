/**
 * The @name being typed before the caret: at the start or after a character that
 * cannot be part of an e-mail address or a name, like the server's mention
 * pattern.
 */
export function mentionAt(text: string, caret: number): { start: number; query: string } | null {
  const match = /(?:^|[^a-zA-Z0-9._@-])@([a-z0-9._-]{0,63})$/.exec(text.slice(0, caret));
  if (!match) return null;
  const query = match[1] ?? '';
  return { start: caret - query.length - 1, query };
}
