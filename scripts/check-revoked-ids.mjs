#!/usr/bin/env node
// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Fails when a bundled or synced library layer names a technique id that the
// bundled ATT&CK data has revoked or deprecated, and the row was not remapped
// to the id that replaced it.
//
// A revoked or deprecated id is not "unknown": the bundle still carries the
// retired object, so `sync-library-layers.mjs --check` (which only flags ids the
// bundle does not know at all) and the live-id currency guard both let it pass,
// and the matrix silently has no live cell to colour for that row. This check
// closes that gap across every layer the build ships: the published and bundled
// library layers (src/assets/data/library-layers) and the per-mission Lylat
// layers served for manual import (src/assets/data/lylat-mission-layers).
//
// It reuses the sync's own bundle index and per-layer resolver, so "revoked or
// deprecated" means exactly what the sync and the app mean by it (MITRE's
// `revoked` / `x_mitre_deprecated` flags, with the `revoked-by` chain giving the
// successor). ATLAS layers and other domains with no bundled matrix are left
// unchecked, as they are by the sync.
//
// This check only reports; it does not remap a row. The fix for a flagged row is
// to change its techniqueID to the successor id (or drop it when there is none),
// which is a separate, reviewed change.
//
//   node scripts/check-revoked-ids.mjs              check this repository
//   node scripts/check-revoked-ids.mjs --root DIR   check DIR instead

import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { loadBundles, resolveLayer, validateLayer } from './sync-library-layers.mjs';

/** Directories whose *.json files are ATT&CK Navigator layers the build ships. */
export const LAYER_DIRS = ['src/assets/data/library-layers', 'src/assets/data/lylat-mission-layers'];

/** Manifests that sit beside the layers but are not layers themselves. */
const NOT_A_LAYER = new Set(['index.json', 'library-sync.json']);

/** Every shipped layer file, as `{ dir, name }`, in a stable order. */
export function layerFiles(root) {
  const out = [];
  for (const dir of LAYER_DIRS) {
    const abs = join(root, dir);
    if (!existsSync(abs)) continue;
    for (const name of readdirSync(abs).sort()) {
      if (name.endsWith('.json') && !NOT_A_LAYER.has(name)) out.push({ dir, name });
    }
  }
  return out;
}

/**
 * Rows across all shipped layers whose techniqueID the bundled data has revoked
 * or deprecated. Each hit is `{ file, domain, id, successor }`, with `successor`
 * the replacement id from the `revoked-by` chain, or null when ATT&CK recorded
 * none. A file that does not parse as a layer (a manifest) is skipped.
 */
export function scanRevoked(root, bundles = loadBundles(root)) {
  const files = layerFiles(root);
  const hits = [];
  let layers = 0;
  let rows = 0;
  for (const { dir, name } of files) {
    const layer = JSON.parse(readFileSync(join(root, dir, name), 'utf8'));
    if (validateLayer(layer).length) continue; // a manifest, not a layer
    layers += 1;
    rows += layer.techniques.length;
    const { retired } = resolveLayer(layer, bundles);
    if (!retired) continue;
    for (const { id, successor } of retired) hits.push({ file: `${dir}/${name}`, domain: layer.domain, id, successor });
  }
  return { files: layers, rows, hits };
}

function main(argv) {
  const at = argv.indexOf('--root');
  const root = at >= 0 ? resolve(argv[at + 1]) : resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const { files, rows, hits } = scanRevoked(root);
  if (hits.length) {
    for (const h of hits) {
      const fix = h.successor ? `remap to ${h.successor}` : 'no successor in the bundle: drop the row or map it by hand';
      console.error(`check-revoked-ids: ${h.file} names ${h.id} (${h.domain}), which the bundled data has revoked or deprecated — ${fix}`);
    }
    console.error(`check-revoked-ids: ${hits.length} row(s) name a revoked or deprecated id across ${files} layers; remap each (not in this check's scope) or the matrix cannot colour them`);
    return 1;
  }
  console.log(`check-revoked-ids: ${rows} rows across ${files} layers; none names a revoked or deprecated technique id`);
  return 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) process.exit(main(process.argv.slice(2)));
