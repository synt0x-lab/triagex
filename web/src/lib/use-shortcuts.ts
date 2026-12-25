import { useEffect, useRef } from 'react';

/** Shortcut handlers by KeyboardEvent.key ("j", "Enter", "Escape", "A" for Shift+A, "?"). */
export type Shortcuts = Partial<Record<string, () => void>>;

/**
 * Reports whether a key press belongs to something else: typing in a field, a
 * select, an open dialog, or a browser or screen-reader shortcut (Ctrl, Alt, Meta).
 */
export function ignoresShortcuts(event: KeyboardEvent): boolean {
  if (
    event.defaultPrevented ||
    event.ctrlKey ||
    event.altKey ||
    event.metaKey ||
    event.isComposing
  ) {
    return true;
  }
  const target = event.target;
  if (target instanceof HTMLElement) {
    // Checkboxes and buttons do not take typing: a selected row keeps j / k working.
    const field = target.closest(
      'input:not([type="checkbox"], [type="radio"], [type="button"], [type="submit"], [type="reset"]), textarea, select, [role="combobox"]',
    );
    if (target.isContentEditable || field) {
      return true;
    }
  }
  return document.querySelector('dialog[open]') !== null;
}

/**
 * Calls the handler of a pressed key (keyboard shortcuts). Handlers may
 * change on every render; the listener is registered once.
 */
export function useShortcuts(shortcuts: Shortcuts, enabled = true) {
  const current = useRef(shortcuts);
  useEffect(() => {
    current.current = shortcuts;
  });
  useEffect(() => {
    if (!enabled) {
      return;
    }
    const onKeyDown = (event: KeyboardEvent) => {
      if (ignoresShortcuts(event)) {
        return;
      }
      const handler = current.current[event.key];
      if (handler) {
        event.preventDefault();
        handler();
      }
    };
    document.addEventListener('keydown', onKeyDown);
    return () => {
      document.removeEventListener('keydown', onKeyDown);
    };
  }, [enabled]);
}
