// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Tests for check-revoked-ids.mjs. The real repository is clean; a planted
// revoked or deprecated id is flagged with its successor in any layer; an unknown
// id fails on an unpinned (bundled or mission) layer but not on a synced one; a
// broken .json among the layers fails instead of hiding its rows; and the command
// itself (exported main) returns the right exit code on both folders.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { indexBundle } from './sync-library-layers.mjs';
import { scanRevoked, layerFiles, main, LIBRARY_DIR, MISSION_DIR } from './check-revoked-ids.mjs';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');

// ─── Synthetic bundles: one revoked id with a successor, one deprecated without ─

const pattern = (id, attackId, phases, extra = {}) => ({
  type: 'attack-pattern', id,
  external_references: [{ source_name: 'mitre-attack', external_id: attackId }],
  kill_chain_phases: phases.map((p) => ({ phase_name: p })),
  ...extra,
});
const ENTERPRISE = {
  objects: [
    { type: 'x-mitre-collection', id: 'x-mitre-collection--1', x_mitre_version: '20.1' },
    pattern('attack-pattern--1', 'T1190', ['initial-access']),
    pattern('attack-pattern--2', 'T1070.001', ['defense-evasion'], { revoked: true }),
    pattern('attack-pattern--3', 'T1070', ['defense-evasion']),
    pattern('attack-pattern--4', 'T1562', ['defense-evasion'], { x_mitre_deprecated: true }),
    { type: 'relationship', id: 'relationship--1', relationship_type: 'revoked-by', source_ref: 'attack-pattern--2', target_ref: 'attack-pattern--3' },
  ],
};
const EMPTY = (v) => ({ objects: [{ type: 'x-mitre-collection', id: `x-mitre-collection--${v}`, x_mitre_version: v }] });
const BUNDLES = { enterprise: indexBundle(ENTERPRISE), ics: indexBundle(EMPTY('20.1')), mobile: indexBundle(EMPTY('20.1')), f3: indexBundle(EMPTY('1.3')) };

const layer = (name, rows, domain = 'enterprise-attack') => ({
  name, description: `${name} description.`, domain, versions: { attack: '20', navigator: '4.9', layer: '4.5' },
  techniques: rows.map(([techniqueID, tactic]) => ({ techniqueID, ...(tactic ? { tactic } : {}) })),
});

/** A throwaway repo root: the four bundle files, plus the given library / mission layers and an optional lock. */
function makeRepo({ library = {}, mission = {}, lock = null } = {}) {
  const dir = mkdtempSync(join(tmpdir(), 'revoked-'));
  const data = join(dir, 'src/assets/data');
  mkdirSync(join(dir, LIBRARY_DIR), { recursive: true });
  mkdirSync(join(dir, MISSION_DIR), { recursive: true });
  writeFileSync(join(data, 'enterprise-attack.json'), JSON.stringify(ENTERPRISE));
  writeFileSync(join(data, 'ics-attack.json'), JSON.stringify(EMPTY('20.1')));
  writeFileSync(join(data, 'mobile-attack.json'), JSON.stringify(EMPTY('20.1')));
  writeFileSync(join(data, 'f3-attack.json'), JSON.stringify(EMPTY('1.3')));
  for (const [name, value] of Object.entries(library)) writeFileSync(join(dir, LIBRARY_DIR, name), typeof value === 'string' ? value : JSON.stringify(value, null, 2));
  for (const [name, value] of Object.entries(mission)) writeFileSync(join(dir, MISSION_DIR, name), typeof value === 'string' ? value : JSON.stringify(value, null, 2));
  if (lock) writeFileSync(join(dir, 'src/assets/data/library-layers/library-sync.json'), JSON.stringify(lock, null, 2));
  return dir;
}
const cleanup = (dir) => rmSync(dir, { recursive: true, force: true });
/** Run main without the finding lines spilling into the test report. */
function silently(fn) {
  const { error, log } = console;
  console.error = () => {}; console.log = () => {};
  try { return fn(); } finally { console.error = error; console.log = log; }
}

// ─── The real repository is clean, and ATLAS rows are counted as not-checked ────

test('the real repository has no findings, and reports checked vs not-checked rows', () => {
  const r = scanRevoked(ROOT);
  assert.deepEqual(r.invalid, [], JSON.stringify(r.invalid));
  assert.deepEqual(r.retired, [], JSON.stringify(r.retired));
  assert.deepEqual(r.unknownUnpinned, [], JSON.stringify(r.unknownUnpinned));
  assert.ok(r.rowsChecked > 10000, `rowsChecked ${r.rowsChecked}`);
  assert.ok(r.rowsUnchecked > 0, 'ATLAS rows must be counted as not checked, not silently dropped');
  assert.equal(r.rowsChecked + r.rowsUnchecked > r.layers, true);
  assert.equal(silently(() => main(['--root', ROOT])), 0);
});

test('layerFiles lists layers across both folders and skips the manifests', () => {
  const names = layerFiles(ROOT).map((f) => f.name);
  assert.equal(names.includes('index.json'), false);
  assert.equal(names.includes('library-sync.json'), false);
  assert.ok(names.some((n) => n.startsWith('study-')), 'synced case-study layers are listed');
  const dirs = new Set(layerFiles(ROOT).map((f) => f.dir));
  assert.ok(dirs.has(LIBRARY_DIR) && dirs.has(MISSION_DIR), 'both folders are scanned');
});

// ─── Revoked / deprecated ids are flagged with their successor, in any layer ────

test('a revoked id is flagged with its successor, a deprecated id with null', () => {
  const dir = makeRepo({ library: { 'a.json': layer('A', [['T1190', 'initial-access'], ['T1070.001', 'defense-evasion'], ['T1562', 'defense-evasion']]) } });
  try {
    const { retired } = scanRevoked(dir, BUNDLES);
    assert.deepEqual(retired.map((h) => [h.id, h.successor]).sort(), [['T1070.001', 'T1070'], ['T1562', null]]);
    assert.equal(silently(() => main(['--root', dir])), 1, 'the command exits non-zero');
  } finally { cleanup(dir); }
});

test('a revoked id in a mission layer is flagged too (the second folder is scanned)', () => {
  const dir = makeRepo({ mission: { 'm.json': layer('M', [['T1070.001', 'defense-evasion']]) } });
  try {
    const { retired } = scanRevoked(dir, BUNDLES);
    assert.equal(retired.length, 1);
    assert.match(retired[0].file, /lylat-mission-layers\/m\.json$/);
    assert.equal(silently(() => main(['--root', dir])), 1);
  } finally { cleanup(dir); }
});

// ─── Unknown ids: fail on an unpinned layer, tolerated on a synced one ──────────

test('an unknown id fails on a bundled library layer and on a mission layer', () => {
  const lib = makeRepo({ library: { 'bundled.json': layer('B', [['T9999', 'impact']]) } });
  const mis = makeRepo({ mission: { 'm.json': layer('M', [['T9999', 'impact']]) } });
  try {
    assert.deepEqual(scanRevoked(lib, BUNDLES).unknownUnpinned.map((h) => h.id), ['T9999']);
    assert.equal(silently(() => main(['--root', lib])), 1);
    assert.deepEqual(scanRevoked(mis, BUNDLES).unknownUnpinned.map((h) => h.id), ['T9999']);
    assert.equal(silently(() => main(['--root', mis])), 1);
  } finally { cleanup(lib); cleanup(mis); }
});

test('an unknown id on a SYNCED library layer is left to the sync lock, not failed here', () => {
  const dir = makeRepo({ library: { 'study-x.json': layer('X', [['T9999', 'impact']]) }, lock: { files: [{ file: 'study-x.json' }] } });
  try {
    assert.deepEqual(scanRevoked(dir).unknownUnpinned, []);
    assert.equal(silently(() => main(['--root', dir])), 0);
  } finally { cleanup(dir); }
});

// ─── A valid clean repo passes; live / ATLAS rows are not flagged ───────────────

test('live ids pass, ATLAS ids are counted as not-checked, and the command exits 0', () => {
  const dir = makeRepo({
    library: { 'live.json': layer('Live', [['T1190', 'initial-access'], ['T1070', 'defense-evasion']]) },
    mission: { 'atlas.json': layer('Atlas', [['AML.T0051', 'ml-attack-staging']], 'atlas-atlas') },
  });
  try {
    const r = scanRevoked(dir, BUNDLES);
    assert.deepEqual([r.invalid, r.retired, r.unknownUnpinned], [[], [], []]);
    assert.equal(r.rowsUnchecked, 1, 'the ATLAS row is counted as not checked');
    assert.equal(r.rowsChecked, 2);
    assert.equal(silently(() => main(['--root', dir])), 0);
  } finally { cleanup(dir); }
});

// ─── A broken layer cannot hide its rows (gap 1) ────────────────────────────────

test('a layer broken enough to hide its rows fails, printing its first problem', () => {
  // no `name`, and it carries a revoked id: it must fail as invalid, not be skipped.
  const broken = { domain: 'enterprise-attack', versions: { layer: '4.5' }, techniques: [{ techniqueID: 'T1070.001', tactic: 'defense-evasion' }] };
  const dir = makeRepo({ library: { 'broken.json': broken } });
  try {
    const { invalid, layers } = scanRevoked(dir, BUNDLES);
    assert.equal(invalid.length, 1);
    assert.match(invalid[0].file, /broken\.json$/);
    assert.equal(invalid[0].problem, 'no name');
    assert.equal(layers, 0, 'the broken file is not counted as a checked layer');
    assert.equal(silently(() => main(['--root', dir])), 1);
  } finally { cleanup(dir); }
});

test('a non-JSON / non-object .json among the layers fails as invalid', () => {
  const dir = makeRepo({ library: { 'stray.json': '[1,2,3]', 'bad.json': '{not json' } });
  try {
    const { invalid } = scanRevoked(dir, BUNDLES);
    assert.equal(invalid.length, 2);
    assert.ok(invalid.some((i) => /stray\.json$/.test(i.file) && i.problem === 'not a JSON object'));
    assert.ok(invalid.some((i) => /bad\.json$/.test(i.file) && /invalid JSON/.test(i.problem)));
    assert.equal(silently(() => main(['--root', dir])), 1);
  } finally { cleanup(dir); }
});
