// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Tests for the R5 style-token drift gate, including the planted-fault proof:
// a raw font-size or a raw colour literal is detected, while scale tokens and
// custom-property token DEFINITIONS are not.
import { test } from 'node:test';
import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import {
  scanCss,
  scanRoot,
  scanStrictFile,
  evaluate,
  STRICT_FILES,
  BASELINE_FONT_SIZE_LITERALS,
  BASELINE_COLOUR_LITERALS,
} from './check-style-tokens.mjs';

const ROOT = fileURLToPath(new URL('..', import.meta.url));

test('a raw font-size literal and a raw hex usage are both counted (the planted fault)', () => {
  const { fontSizes, colours } = scanCss('.x { font-size: 13px; color: #abc123; }');
  assert.equal(fontSizes, 1);
  assert.equal(colours, 1);
});

test('functional colour literals (rgb/rgba/hsl/hsla with numbers) are counted', () => {
  assert.equal(scanCss('.x { background: rgba(0, 0, 0, 0.5); }').colours, 1);
  assert.equal(scanCss('.x { color: rgb(255 255 255 / 4%); border-color: hsl(210 40% 50%); }').colours, 2);
  // A function whose argument is a token is not a literal.
  assert.equal(scanCss('.x { background: rgb(var(--rgb-accent)); }').colours, 0);
});

test('a functional colour on a custom-property declaration is a DEFINITION, not a usage', () => {
  assert.equal(scanCss(':root { --bg-soft: rgb(255 255 255 / 4.5%); }').colours, 0);
});

test('scale tokens and token var() references are NOT counted', () => {
  const { fontSizes, colours } = scanCss('.x { font-size: var(--t-14); color: var(--accent); }');
  assert.equal(fontSizes, 0);
  assert.equal(colours, 0);
});

test('a hex on a custom-property declaration is a token DEFINITION, not a usage', () => {
  const { colours } = scanCss(':root { --accent: #b794ff; --bg: #0a0a12; }');
  assert.equal(colours, 0);
});

test('hex / sizes inside block comments are ignored', () => {
  const { fontSizes, colours } = scanCss('/* font-size: 9px; brand #ecebf5 */ .x { color: var(--fg); }');
  assert.equal(fontSizes, 0);
  assert.equal(colours, 0);
});

test('the live stylesheets sit at or below the recorded baseline (no drift)', () => {
  const { fontSizes, colours } = scanRoot(ROOT);
  assert.ok(
    fontSizes <= BASELINE_FONT_SIZE_LITERALS,
    `raw font-size literals ${fontSizes} exceed baseline ${BASELINE_FONT_SIZE_LITERALS}`,
  );
  assert.ok(
    colours <= BASELINE_COLOUR_LITERALS,
    `raw colour literals ${colours} exceed baseline ${BASELINE_COLOUR_LITERALS}`,
  );
});

// ── Strict mode: the bar + nav-rail chrome carry zero raw literals. ──
test('every strict file (bar + nav-rail) currently scans to zero raw literals', () => {
  for (const rel of STRICT_FILES) {
    const { fontSizes, colours } = scanStrictFile(ROOT, rel);
    assert.equal(fontSizes, 0, `${rel} has ${fontSizes} raw font-size literal(s)`);
    assert.equal(colours, 0, `${rel} has ${colours} raw colour literal(s)`);
  }
});

test('a clean repo passes both modes (no errors)', () => {
  const total = { fontSizes: BASELINE_FONT_SIZE_LITERALS, colours: BASELINE_COLOUR_LITERALS };
  const strict = STRICT_FILES.map((rel) => ({ rel, fontSizes: 0, colours: 0 }));
  assert.deepEqual(evaluate(total, strict), []);
});

// The planted fault, proven FAILING IN EACH MODE.
test('[planted fault — ratchet mode] one extra whole-repo literal fails', () => {
  const strict = STRICT_FILES.map((rel) => ({ rel, fontSizes: 0, colours: 0 }));
  const fontFault = evaluate({ fontSizes: BASELINE_FONT_SIZE_LITERALS + 1, colours: BASELINE_COLOUR_LITERALS }, strict);
  assert.equal(fontFault.length, 1);
  assert.match(fontFault[0], /font-size literals rose/);
  const colourFault = evaluate({ fontSizes: BASELINE_FONT_SIZE_LITERALS, colours: BASELINE_COLOUR_LITERALS + 1 }, strict);
  assert.equal(colourFault.length, 1);
  assert.match(colourFault[0], /colour literals rose/);
});

test('[planted fault — strict mode] one raw literal in a strict file fails even at baseline', () => {
  const total = { fontSizes: BASELINE_FONT_SIZE_LITERALS, colours: BASELINE_COLOUR_LITERALS };
  // A planted `font-size: 13px; color:#abc123;` in the toolbar sheet.
  const planted = scanCss('.x { font-size: 13px; color:#abc123; }');
  const strict = [
    { rel: STRICT_FILES[0], fontSizes: planted.fontSizes, colours: planted.colours },
    { rel: STRICT_FILES[1], fontSizes: 0, colours: 0 },
  ];
  const errors = evaluate(total, strict);
  assert.equal(errors.length, 2);
  assert.ok(errors.some((e) => /raw font-size literal/.test(e) && e.includes(STRICT_FILES[0])));
  assert.ok(errors.some((e) => /raw colour literal/.test(e) && e.includes(STRICT_FILES[0])));
});
