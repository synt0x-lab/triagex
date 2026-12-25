import { correction, generate } from 'lean-qr';
import { useMemo } from 'react';

interface QRCodeProps {
  /** The text to encode, e.g. an otpauth URI. */
  value: string;
  /** Accessible name of the image. */
  label: string;
  /** Rendered width and height in CSS pixels. */
  size?: number;
}

/** The quiet zone around the code, in modules (ISO/IEC 18004 asks for four). */
const quietZone = 4;

/**
 * A QR code drawn as an inline SVG from React elements. The value is encoded in
 * the browser (lean-qr): it contains the TOTP key, so it is never sent to an
 * image service, and no data: URL or innerHTML is used (Content Security Policy).
 */
export function QRCode({ value, label, size = 200 }: QRCodeProps) {
  const path = useMemo(() => {
    const code = generate(value, { minCorrectionLevel: correction.M });
    // One horizontal run per row segment keeps the path short.
    const parts: string[] = [];
    for (let y = 0; y < code.size; y++) {
      let x = 0;
      while (x < code.size) {
        if (!code.get(x, y)) {
          x++;
          continue;
        }
        const start = x;
        while (x < code.size && code.get(x, y)) {
          x++;
        }
        parts.push(`M${start + quietZone} ${y + quietZone}h${x - start}v1h${start - x}z`);
      }
    }
    return { d: parts.join(''), modules: code.size + 2 * quietZone };
  }, [value]);

  return (
    <svg
      role="img"
      aria-label={label}
      width={size}
      height={size}
      viewBox={`0 0 ${path.modules} ${path.modules}`}
      shapeRendering="crispEdges"
      // Dark on light in both colour schemes: scanners need the contrast.
      className="rounded-md bg-white"
    >
      <rect width={path.modules} height={path.modules} fill="#fff" />
      <path d={path.d} fill="#000" />
    </svg>
  );
}
