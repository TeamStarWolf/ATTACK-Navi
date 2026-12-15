#!/usr/bin/env node
// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Backstop for the technique ids in every layer the build ships: the published
// and bundled library layers (src/assets/data/library-layers) and the per-mission
// Lylat layers (src/assets/data/lylat-mission-layers). It fails when
//
//   * a .json in those folders that is not one of the manifests is not a valid
//     Navigator layer (so a layer broken enough to hide its rows cannot pass);
//   * any layer names an id the bundled data has REVOKED or DEPRECATED — the
//     retired object survives in the bundle, so the id still resolves and nothing
//     else fails on it, yet the matrix has no live cell to colour;
//   * an UNPINNED layer (a bundled library layer or a mission layer) names an id
//     the bundle does not know at all.
//
// What covers what, so the gates do not overlap by accident:
//   - sync-library-layers.mjs --check pins the 166 SYNCED library layers by
//     sha256 and records each unknown id in library-sync.json; those files target
//     the library's ATT&CK version and may carry ids this bundle lacks, so their
//     unknown ids are tolerated-and-logged there, not failed here.
//   - The 37 bundled library layers and the 35 mission layers are pinned by no
//     hash anywhere, so this is the only check that reads them: it fails on an
//     unknown id in them, as well as on a retired id or a broken file in any of
//     them.
//   - Retired/deprecated ids fail in EVERY layer, synced included: the bundle
//     knows the id and its successor, so the row can and must be remapped.
//
// ATLAS ids (AML.*) and domains with no bundled matrix have no live set to check
// against; their rows are counted and reported as not checked, not failed. This
// check only reports — it remaps no row and edits no layer.
//
//   node scripts/check-revoked-ids.mjs              check this repository
//   node scripts/check-revoked-ids.mjs --root DIR   check DIR instead

import { readdirSync, readFileSync, existsSync } from 'node:fs';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';
import { loadBundles, resolveLayer, validateLayer } from './sync-library-layers.mjs';

export const LIBRARY_DIR = 'src/assets/data/library-layers';
export const MISSION_DIR = 'src/assets/data/lylat-mission-layers';
export const LAYER_DIRS = [LIBRARY_DIR, MISSION_DIR];
export const SYNC_LOCK = `${LIBRARY_DIR}/library-sync.json`;

/** Manifests that sit beside the layers but are not layers themselves. */
const NOT_A_LAYER = new Set(['index.json', 'library-sync.json']);

/**
 * The library-layers files pinned by sha256 in library-sync.json (the synced set).
 * The sync's own --check records and checks their unknown ids, so this check does
 * not also fail on them. Returns an empty set when there is no lock (e.g. a test
 * fixture), which makes every layer count as unpinned.
 */
export function syncedFiles(root) {
  const p = join(root, SYNC_LOCK);
  if (!existsSync(p)) return new Set();
  try {
    return new Set((JSON.parse(readFileSync(p, 'utf8')).files ?? []).map((f) => f.file));
  } catch {
    return new Set();
  }
}

/** Every .json under the layer folders that is not a manifest, as `{ dir, name }`. */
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
 * Scan the shipped layers. Returns:
 *   invalid:          [{ file, problem }]  a .json that is not a valid layer
 *   retired:          [{ file, domain, id, successor }]  revoked/deprecated id, any layer
 *   unknownUnpinned:  [{ file, domain, id }]  unknown id on a bundled or mission layer
 *   layers, rowsChecked, rowsUnchecked      counts (unchecked = ATLAS / no bundled matrix)
 */
export function scanRevoked(root, bundles = loadBundles(root), synced = syncedFiles(root)) {
  const invalid = [];
  const retired = [];
  const unknownUnpinned = [];
  let layers = 0;
  let rowsChecked = 0;
  let rowsUnchecked = 0;
  for (const { dir, name } of layerFiles(root)) {
    const file = `${dir}/${name}`;
    let layer;
    try {
      layer = JSON.parse(readFileSync(join(root, dir, name), 'utf8'));
    } catch (e) {
      invalid.push({ file, problem: `invalid JSON: ${e.message}` });
      continue;
    }
    const problems = validateLayer(layer);
    if (problems.length) {
      invalid.push({ file, problem: problems[0] });
      continue;
    }
    layers += 1;
    const found = resolveLayer(layer, bundles);
    const unchecked = found.unchecked ?? 0;
    rowsUnchecked += unchecked;
    rowsChecked += layer.techniques.length - unchecked;
    for (const { id, successor } of found.retired ?? []) retired.push({ file, domain: layer.domain, id, successor });
    const pinned = dir === LIBRARY_DIR && synced.has(name);
    if (!pinned) for (const id of found.unknown ?? []) unknownUnpinned.push({ file, domain: layer.domain, id });
  }
  return { layers, rowsChecked, rowsUnchecked, invalid, retired, unknownUnpinned };
}

export function main(argv) {
  const at = argv.indexOf('--root');
  const root = at >= 0 ? resolve(argv[at + 1]) : resolve(dirname(fileURLToPath(import.meta.url)), '..');
  const { layers, rowsChecked, rowsUnchecked, invalid, retired, unknownUnpinned } = scanRevoked(root);
  if (invalid.length || retired.length || unknownUnpinned.length) {
    for (const { file, problem } of invalid) {
      console.error(`check-revoked-ids: ${file} is not a valid layer (${problem}); every .json in the layer folders except the manifests must be a layer`);
    }
    for (const h of retired) {
      const fix = h.successor ? `remap to ${h.successor}` : 'no successor in the bundle: drop the row or map it by hand';
      console.error(`check-revoked-ids: ${h.file} names ${h.id} (${h.domain}), which the bundled data has revoked or deprecated — ${fix}`);
    }
    for (const h of unknownUnpinned) {
      console.error(`check-revoked-ids: ${h.file} names ${h.id} (${h.domain}), which the bundled data does not know — fix the id or remove the row (this layer is not pinned in library-sync.json)`);
    }
    console.error(`check-revoked-ids: ${invalid.length} invalid file(s), ${retired.length} revoked/deprecated row(s), ${unknownUnpinned.length} unknown-id row(s) on unpinned layers`);
    return 1;
  }
  console.log(`check-revoked-ids: ${layers} layers, ${rowsChecked} rows checked, ${rowsUnchecked} rows not checked (ATLAS ids / domains with no bundled matrix); none names a revoked or deprecated id, and no unpinned layer names an id the bundle does not know`);
  return 0;
}

if (import.meta.url === pathToFileURL(process.argv[1] ?? '').href) process.exit(main(process.argv.slice(2)));
