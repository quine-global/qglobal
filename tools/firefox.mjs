// Builds the Firefox edition in dist/firefox: the extension's files, with
// manifest.json patched by manifest.firefox.json (a JSON merge patch,
// RFC 7386: objects merge, null deletes a key, anything else replaces it).
//
//   node tools/firefox.mjs [out dir]
//
// Then about:debugging → This Firefox → Load Temporary Add-on… →
// dist/firefox/manifest.json. The store (quine-store) applies the same
// patch when it packs and signs the .xpi.

import { execFileSync } from 'node:child_process';
import { cpSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';

const root = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const out = resolve(process.argv[2] ?? join(root, 'dist/firefox'));

export function mergePatch(target, patch) {
  if (patch === null || typeof patch !== 'object' || Array.isArray(patch)) return patch;
  const result = target !== null && typeof target === 'object' && !Array.isArray(target) ? { ...target } : {};
  for (const [k, v] of Object.entries(patch)) {
    if (v === null) delete result[k];
    else result[k] = mergePatch(result[k], v);
  }
  return result;
}

// What the store ships: tracked files, without tests, tools and packaging.
const skip = /^(test|tests|tools|node_modules|dist|\.forgejo|\.github)\/|^(package(-lock)?\.json|manifest\.firefox\.json|README.*|LICENSE.*|\.git.*)$/;
const files = execFileSync('git', ['ls-files'], { cwd: root, encoding: 'utf8' })
  .split('\n')
  .filter((f) => f && !skip.test(f));

rmSync(out, { recursive: true, force: true });
for (const f of files) {
  mkdirSync(dirname(join(out, f)), { recursive: true });
  cpSync(join(root, f), join(out, f));
}
const read = (f) => JSON.parse(readFileSync(join(root, f), 'utf8'));
const manifest = mergePatch(read('manifest.json'), read('manifest.firefox.json'));
writeFileSync(join(out, 'manifest.json'), JSON.stringify(manifest, null, 2) + '\n');
console.log(`${out}: ${manifest.name} ${manifest.version} for Firefox`);
