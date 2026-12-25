import { readdirSync, readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import { dirname, join, sep } from 'node:path';

import type { Plugin } from 'vite';

/** A package whose code ends up in the production bundle. */
interface BundledPackage {
  name: string;
  version: string;
  /** The `license` field of its package.json, as declared (may be empty). */
  license: string;
  /** Its license and notice files (LICENSE*, LICENCE*, COPYING*, NOTICE*). */
  files: { name: string; text: string }[];
}

const licenseFile = /^(licen[cs]e|copying|notice)([-._].*)?$/i;
const nodeModules = '/node_modules/';

/**
 * Records the npm packages whose code the production bundle contains, with their
 * license files, in `outFile`. scripts/licenses classifies them, refuses
 * licenses that are not allowed and writes THIRD_PARTY_LICENSES. The file is written
 * outside dist/, so that the server does not serve it.
 */
export function bundledPackages(outFile: string, alsoBundled: string[] = []): Plugin {
  let root = '';
  return {
    name: 'triagex:bundled-packages',
    apply: 'build',
    configResolved(config) {
      root = config.root;
    },
    generateBundle(_options, bundle) {
      // Packages whose output is not a JavaScript module of a chunk (e.g. the CSS
      // that Tailwind generates) are named by the caller.
      const roots = new Set<string>(
        alsoBundled.map((name) => join(root, 'node_modules', name).replaceAll(sep, '/')),
      );
      for (const output of Object.values(bundle)) {
        if (output.type !== 'chunk') continue;
        for (const id of output.moduleIds) {
          const dir = packageRoot(id);
          if (dir) roots.add(dir);
        }
      }

      const packages = [...roots]
        .map(readPackage)
        .sort((a, b) => a.name.localeCompare(b.name) || a.version.localeCompare(b.version));
      mkdirSync(dirname(outFile), { recursive: true });
      writeFileSync(outFile, `${JSON.stringify(packages, null, 2)}\n`);
    },
  };
}

/**
 * Returns the directory of the package that contains the module, or undefined for the
 * application's own modules. Scoped packages (`@scope/name`) take two path segments.
 */
function packageRoot(id: string): string | undefined {
  // Virtual and query-suffixed module IDs (`\0…`, `?commonjs-proxy`) are cut off.
  // Module IDs use forward slashes on every platform, Windows included.
  const path = id.replace(/^\0/, '').replace(/\?.*$/, '').replaceAll(sep, '/');
  const at = path.lastIndexOf(nodeModules);
  if (at < 0) return undefined;
  const rest = path.slice(at + nodeModules.length).split('/');
  const segments = rest[0]?.startsWith('@') ? 2 : 1;
  if (rest.length <= segments) return undefined;
  return path.slice(0, at + nodeModules.length) + rest.slice(0, segments).join('/');
}

function readPackage(root: string): BundledPackage {
  const manifest = JSON.parse(readFileSync(join(root, 'package.json'), 'utf8')) as {
    name?: string;
    version?: string;
    license?: unknown;
  };
  const files = readdirSync(root, { withFileTypes: true })
    .filter((e) => e.isFile() && licenseFile.test(e.name))
    .map((e) => ({ name: e.name, text: readFileSync(join(root, e.name), 'utf8') }))
    .sort((a, b) => a.name.localeCompare(b.name));
  return {
    name: manifest.name ?? '',
    version: manifest.version ?? '',
    license: typeof manifest.license === 'string' ? manifest.license : '',
    files,
  };
}
