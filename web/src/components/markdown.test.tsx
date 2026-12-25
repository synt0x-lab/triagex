import { render, screen } from '@testing-library/react';
import { describe, expect, it } from 'vitest';

import { MarkdownText } from '@/components/markdown';

const files = new Map([
  [7, { previewable: true }],
  [8, { previewable: false }],
]);
const urls = {
  downloadUrl: (id: number) => `/api/v1/attachments/${String(id)}/download`,
  previewUrl: (id: number) => `/api/v1/attachments/${String(id)}/preview`,
};

/** Every attribute value in the rendered output. */
function attributeValues(c: HTMLElement): string[] {
  return [...c.querySelectorAll('*')].flatMap((el) => [...el.attributes].map((a) => a.value));
}

function renderMarkdown(text: string) {
  return render(<MarkdownText text={text} attachments={files} {...urls} />).container;
}

describe('MarkdownText', () => {
  it('renders CommonMark and GFM', () => {
    const c = renderMarkdown(
      '# Title\n\n**bold** ~~gone~~\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n- [x] done\n',
    );
    expect(c.querySelector('h1')?.textContent).toBe('Title');
    expect(c.querySelector('strong')?.textContent).toBe('bold');
    expect(c.querySelector('del')?.textContent).toBe('gone');
    expect(c.querySelectorAll('td')).toHaveLength(2);
    expect(c.querySelector('input[type="checkbox"]')).toBeChecked();
  });

  it('shows raw HTML as text and never renders it', () => {
    const c = renderMarkdown(
      '<script>alert(1)</script>\n\nText <img src=x onerror="alert(1)"> and <b>bold</b>\n\n<iframe src="https://evil.example"></iframe>',
    );
    expect(c.querySelector('script, iframe, b, img')).toBeNull();
    expect(c.textContent).toContain('<script>alert(1)</script>');
    expect(c.textContent).toContain('<img src=x onerror="alert(1)">');
    expect(c.querySelector('[onerror], [src="x"]')).toBeNull();
  });

  it('links only http, https and mailto, without referrer', () => {
    const c = renderMarkdown(
      '[web](https://example.com/a) [mail](mailto:sec@example.com) [js](javascript:alert(1)) [data](data:text/html,<b>x</b>) [vb](vbscript:x) [rel](/admin)',
    );
    const links = [...c.querySelectorAll('a')];
    expect(links.map((a) => a.getAttribute('href'))).toEqual([
      'https://example.com/a',
      'mailto:sec@example.com',
    ]);
    expect(links[0]).toHaveAttribute('rel', 'noopener noreferrer nofollow');
    expect(links[0]).toHaveAttribute('target', '_blank');
    expect(screen.getByText('js').closest('a')).toBeNull();
    for (const v of attributeValues(c)) {
      expect(v).not.toMatch(/javascript:|data:|vbscript:/);
    }
  });

  it('shows images only from the own attachments', () => {
    const c = renderMarkdown(
      '![shot](attachment:7) ![tracker](https://evil.example/pixel.png) ![other](attachment:9) ![pdf](attachment:8) [report](attachment:8)',
    );
    const images = [...c.querySelectorAll('img')];
    expect(images).toHaveLength(1);
    expect(images[0]).toHaveAttribute('src', '/api/v1/attachments/7/preview');
    expect(images[0]).toHaveAttribute('referrerpolicy', 'no-referrer');
    expect(c.textContent).toContain('[tracker]');
    for (const v of attributeValues(c)) {
      expect(v).not.toContain('evil.example');
    }
    expect(screen.getByText('report').closest('a')).toHaveAttribute(
      'href',
      '/api/v1/attachments/8/download',
    );
  });

  it('prefixes footnote IDs so that they cannot collide with the page', () => {
    const c = renderMarkdown('Text[^1]\n\n[^1]: Note');
    const ids = [...c.querySelectorAll('[id]')].map((el) => el.id);
    expect(ids.length).toBeGreaterThan(0);
    for (const id of ids) {
      expect(id).toMatch(/^user-content-/);
    }
    for (const el of c.querySelectorAll('[aria-describedby]')) {
      expect(ids).toContain(el.getAttribute('aria-describedby'));
    }
  });
});
