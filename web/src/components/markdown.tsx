import type { Nodes as HastNodes, Root as HastRoot } from 'hast';
import type { Nodes, Root } from 'mdast';
import Markdown, { type Components } from 'react-markdown';
import remarkGfm from 'remark-gfm';

import { linkClass } from '@/components/styles';

/** The attachment reference scheme: `![alt](attachment:42)` or `[file](attachment:42)`. */
const attachmentPattern = /^attachment:([1-9][0-9]{0,17})$/;

/** Schemes a link may use; everything else is shown without a link. */
const linkSchemes = /^(https?:|mailto:)/i;

/**
 * Turns raw HTML into text: the source's HTML is shown as written and never
 * rendered. react-markdown drops HTML without rehype-raw; showing it is
 * clearer for the reader than silently losing part of the text.
 */
function remarkHtmlAsText() {
  return (tree: Root) => {
    const walk = (node: Nodes) => {
      if ('children' in node) {
        for (const child of node.children) {
          walk(child);
        }
      }
      if (node.type === 'html') {
        // The node becomes a text node with the same value.
        (node as unknown as { type: string }).type = 'text';
      }
    };
    walk(tree);
  };
}

/** The prefix of every ID in rendered Markdown (react-markdown's clobber prefix). */
const idPrefix = 'user-content-';

/**
 * Prefixes the IDs that the footnotes of GFM leave unprefixed (the label of the
 * footnote section) and the references to them, so that no ID of rendered
 * Markdown can collide with one of the page.
 */
function rehypePrefixIds() {
  const prefix = (v: string) => (v.startsWith(idPrefix) ? v : idPrefix + v);
  return (tree: HastRoot) => {
    const walk = (node: HastNodes) => {
      if (node.type === 'element') {
        const p = node.properties;
        if (typeof p.id === 'string') {
          p.id = prefix(p.id);
        }
        if (p.ariaDescribedBy) {
          p.ariaDescribedBy = p.ariaDescribedBy.map(prefix);
        }
      }
      if ('children' in node) {
        for (const child of node.children) {
          walk(child);
        }
      }
    };
    walk(tree);
  };
}

interface MarkdownTextProps {
  /** The Markdown source (CommonMark with GFM tables, task lists, strikethrough). */
  text: string;
  /**
   * The files that `attachment:<id>` references may name (the finding's or draft's
   * own); other references, and every external image, are not shown.
   */
  attachments?: ReadonlyMap<number, { previewable: boolean }> | undefined;
  /** Where the browser downloads and previews a file. */
  downloadUrl?: (id: number) => string;
  previewUrl?: (id: number) => string;
}

/**
 * Renders user-written Markdown without raw HTML: links only to http,
 * https and mailto addresses, opened in a new tab without referrer; images only
 * from attachments of the same object, served by TriageX itself, so that no external
 * image can track readers.
 */
export function MarkdownText({ text, attachments, downloadUrl, previewUrl }: MarkdownTextProps) {
  const attachmentOf = (url: string) => {
    const m = attachmentPattern.exec(url);
    if (!m?.[1]) {
      return undefined;
    }
    const id = Number(m[1]);
    const a = attachments?.get(id);
    return a ? { id, previewable: a.previewable } : undefined;
  };

  const components: Components = {
    a: ({ href, children }) => {
      const url = href ?? '';
      const file = attachmentOf(url);
      if (file && downloadUrl) {
        return (
          <a href={downloadUrl(file.id)} className={linkClass} download>
            {children}
          </a>
        );
      }
      if (!linkSchemes.test(url)) {
        return <span>{children}</span>;
      }
      return (
        <a href={url} target="_blank" rel="noopener noreferrer nofollow" className={linkClass}>
          {children}
          {!url.toLowerCase().startsWith('mailto:') && (
            <span aria-hidden="true" className="ml-0.5 text-xs">
              ↗
            </span>
          )}
        </a>
      );
    },
    img: ({ src, alt }) => {
      const file = typeof src === 'string' ? attachmentOf(src) : undefined;
      if (!file || !file.previewable || !previewUrl) {
        // External images and files that are not images: the text only.
        return alt ? <span className="italic">[{alt}]</span> : null;
      }
      return (
        <img
          src={previewUrl(file.id)}
          alt={alt ?? ''}
          loading="lazy"
          referrerPolicy="no-referrer"
          className="max-h-96 max-w-full rounded border border-slate-200 dark:border-slate-800"
        />
      );
    },
  };

  return (
    <div className="markdown max-w-prose text-sm">
      <Markdown
        remarkPlugins={[remarkGfm, remarkHtmlAsText]}
        rehypePlugins={[rehypePrefixIds]}
        // Every URL passes through the components above; this keeps the
        // attachment scheme, which the default transform would drop, and empties
        // every other scheme that is not allowed.
        urlTransform={(url) =>
          attachmentPattern.test(url) || linkSchemes.test(url) || url.startsWith('#') ? url : ''
        }
        components={components}
      >
        {text}
      </Markdown>
    </div>
  );
}
