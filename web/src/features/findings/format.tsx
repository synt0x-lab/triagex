import type { ReactNode } from 'react';

import { linkClass } from '@/components/styles';

/** A row of a two-column description list. */
export function Row({ label, children }: { label: string; children: ReactNode }) {
  return (
    <>
      <dt className="text-slate-500">{label}</dt>
      <dd className="min-w-0 break-words">{children}</dd>
    </>
  );
}

/**
 * Only http(s) references become links: report content and comments are
 * untrusted, and a javascript: or data: URL must never be clickable.
 */
function isWebUrl(url: string): boolean {
  try {
    const { protocol } = new URL(url);
    return protocol === 'https:' || protocol === 'http:';
  } catch {
    return false;
  }
}

export function ExternalLink({ url }: { url: string }) {
  return isWebUrl(url) ? (
    <a
      href={url}
      target="_blank"
      rel="noopener noreferrer nofollow"
      className={`${linkClass} break-all`}
    >
      {url}
    </a>
  ) : (
    <span className="break-all">{url}</span>
  );
}

const urlPattern = /https?:\/\/[^\s<>"']+[^\s<>"'.,;:!?)\]]/g;

/** Plain text with its line breaks; web addresses become links, nothing else is interpreted. */
export function PlainText({ text }: { text: string }) {
  const parts: ReactNode[] = [];
  let last = 0;
  for (const match of text.matchAll(urlPattern)) {
    parts.push(text.slice(last, match.index));
    parts.push(<ExternalLink key={match.index} url={match[0]} />);
    last = match.index + match[0].length;
  }
  parts.push(text.slice(last));
  return <p className="max-w-prose text-sm break-words whitespace-pre-wrap">{parts}</p>;
}
