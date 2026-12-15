// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Tests for check-revoked-ids.mjs: the real repository is clean, and a planted
// layer that names a revoked or deprecated id is flagged (with its successor),
// while live ids, ids the bundle does not know at all, and ATLAS ids are not.

import { test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdtempSync, mkdirSync, writeFileSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve, dirname } from 'node:path';
import { fileURLToPath } from 'node:url';
import { indexBundle } from './sync-library-layers.mjs';
import { scanRevoked, layerFiles } from './check-revoked-ids.mjs';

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

function withLayers(files) {
  const dir = mkdtempSync(join(tmpdir(), 'revoked-'));
  const layerDir = join(dir, 'src/assets/data/library-layers');
  mkdirSync(layerDir, { recursive: true });
  for (const [name, value] of Object.entries(files)) writeFileSync(join(layerDir, name), JSON.stringify(value, null, 2));
  return dir;
}

// ─── The real repository is clean ───────────────────────────────────────────────

test('no shipped layer names a revoked or deprecated id on this repository', () => {
  const { hits, files, rows } = scanRevoked(ROOT);
  assert.deepEqual(hits, [], hits.map((h) => `${h.file} ${h.id}`).join(', '));
  assert.ok(files > 200 && rows > 10000, `scanned ${files} layers / ${rows} rows`);
});

test('layerFiles lists layers and skips the manifests beside them', () => {
  const names = layerFiles(ROOT).map((f) => f.name);
  assert.ok(names.includes('index.json') === false, 'index.json is not a layer');
  assert.ok(names.includes('library-sync.json') === false, 'the lock is not a layer');
  assert.ok(names.some((n) => n.startsWith('study-')), 'synced case-study layers are listed');
  assert.ok(names.some((n) => n.startsWith('lylat-')), 'bundled Lylat layers are listed');
});

// ─── A planted layer is flagged ─────────────────────────────────────────────────

test('a row naming a revoked id is flagged with its successor', () => {
  const dir = withLayers({ 'planted.json': layer('Planted', [['T1190', 'initial-access'], ['T1070.001', 'defense-evasion']]) });
  try {
    const { hits } = scanRevoked(dir, BUNDLES);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].id, 'T1070.001');
    assert.equal(hits[0].successor, 'T1070');
    assert.match(hits[0].file, /planted\.json$/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a deprecated id with no successor is flagged with a null successor', () => {
  const dir = withLayers({ 'planted.json': layer('Planted', [['T1562', 'defense-evasion']]) });
  try {
    const { hits } = scanRevoked(dir, BUNDLES);
    assert.equal(hits.length, 1);
    assert.equal(hits[0].id, 'T1562');
    assert.equal(hits[0].successor, null);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('live ids, ids the bundle does not know, and ATLAS ids are not flagged', () => {
  const dir = withLayers({
    'live.json': layer('Live', [['T1190', 'initial-access'], ['T1070', 'defense-evasion']]),
    'unknown.json': layer('Unknown', [['T9999', 'impact']]), // absent from the bundle: the sync's concern, not this one
    'atlas.json': layer('Atlas', [['AML.T0051', 'ml-attack-staging']], 'atlas-atlas'), // no bundled matrix
  });
  try {
    assert.deepEqual(scanRevoked(dir, BUNDLES).hits, []);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test('a non-layer JSON among the layers is skipped, not misread as a layer', () => {
  const dir = withLayers({
    'stray.json': [{ file: 'planted.json', name: 'x' }], // an array: fails validateLayer, not named like a manifest
    'planted.json': layer('Planted', [['T1070.001', 'defense-evasion']]),
  });
  try {
    const { hits, files } = scanRevoked(dir, BUNDLES);
    assert.equal(files, 1, 'only the real layer is counted');
    assert.equal(hits.length, 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
