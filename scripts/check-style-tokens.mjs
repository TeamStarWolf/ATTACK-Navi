// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Unification rule R5 (theme/bar unification, release 1): a CI gate that keeps
// the stylesheets from drifting further off the shared theme tokens. It is a
// RATCHET, not a one-shot purge: Navi carries a large pre-unification debt of
// raw literals (the exact counts are the BASELINEs below and are reported in
// the PR), so the gate fails when a stylesheet ADDS a raw font-size or a raw
// colour literal beyond the recorded baseline. As literals are tokenised in
// later PRs the baselines are lowered; they may never be raised casually.
//
// What counts, and the allow-list (R1/R2):
//   * FONT SIZE — any `font-size:` whose value is a raw number+unit rather than
//     a scale token `var(--t-*)` / `var(--text-*)`. The scale tokens are the
//     allowed forms (R1). Dense data cells keep smaller raw sizes for now and
//     are part of the baseline debt, not a separate exemption.
//   * COLOUR — any literal colour used as a VALUE: a hex (`#rgb[a]` /
//     `#rrggbb[aa]`) OR a functional colour with numeric arguments
//     (`rgb()/rgba()/hsl()/hsla()`), per the R5 clarification. A literal on a
//     custom-property declaration (`--token: …`) is a token DEFINITION — the
//     one legitimate place a literal lives (R2) — and is NOT counted; the older
//     palettes and data colours already in the sheets are the baseline debt.
//     Everything else (a colour in `color:`, `background:`, `box-shadow:` …)
//     is a usage and counts toward the baseline.
//
// Prove it with a planted fault: add one `font-size: 13px;` or `color:#abc123;`
// in any component stylesheet and this gate fails (count > baseline); remove it
// and it passes. The unit test check-style-tokens.test.mjs does exactly that.
//
// Usage: node scripts/check-style-tokens.mjs [--root DIR] [--report]

import { readdirSync, readFileSync, statSync } from 'node:fs';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';

// Baselines: the raw-literal debt the whole repo carries. Lower these as
// literals are tokenised (ratchet down); do not raise them without saying why.
// Lowered in the bar/theme unification review-2 as the bar + nav-rail chrome
// was fully tokenised (−29 font-size, −43 colour).
export const BASELINE_FONT_SIZE_LITERALS = 1655;
export const BASELINE_COLOUR_LITERALS = 2082;

// Strict files: the unified site-bar and nav-rail chrome. These two sheets must
// carry ZERO raw font-size and ZERO raw colour literals — every size on the
// --t-* scale (or a named size token with a reason) and every colour a theme /
// chrome token. The whole-repo ratchet above cannot show a single sheet
// drifting, so these are checked exactly. Paths are relative to <root>/src.
export const STRICT_FILES = [
  'app/components/toolbar/toolbar.component.scss',
  'app/components/nav-rail/nav-rail.component.scss',
  'app/components/viewpoint-selector/viewpoint-selector.component.scss',
];

/** Scan one strict file (path relative to <root>/src). */
export function scanStrictFile(root, rel) {
  return scanCss(readFileSync(join(root, 'src', rel), 'utf8'));
}

const HEX = /#[0-9a-fA-F]{3,8}\b/g;
// Functional colours with numeric arguments: rgb()/rgba()/hsl()/hsla(.
// A function whose first argument is a var()/token (e.g. rgb(var(--x))) is not
// a literal and is not matched (the arg must start with a number).
const FUNC_COLOUR = /\b(?:rgba?|hsla?)\(\s*[0-9.]/gi;
// A custom-property DECLARATION, e.g. "--accent: #b794ff;" (up to ; or }) —
// wherever it sits on a line. Any hex inside is a token definition, not a
// usage, so these are removed before colour usages are counted.
const CUSTOM_PROP_DECL = /--[\w-]+\s*:[^;{}]*(?:;|(?=}))/g;
// A raw font-size value: a number+unit, not a var() reference.
const RAW_FONT_SIZE = /font-size:\s*(?!var\()[0-9.]/g;

/** All .scss files under dir, recursively. */
export function scssFiles(dir) {
  const out = [];
  for (const name of readdirSync(dir)) {
    const p = join(dir, name);
    const st = statSync(p);
    if (st.isDirectory()) out.push(...scssFiles(p));
    else if (name.endsWith('.scss')) out.push(p);
  }
  return out;
}

/** Strip /* *\/ block comments so hex/sizes quoted in prose are not counted. */
function stripComments(css) {
  return css.replace(/\/\*[\s\S]*?\*\//g, '');
}

/** Count raw font-size literals and hex colour usages in one stylesheet. */
export function scanCss(css) {
  const src = stripComments(css);
  const fontSizes = (src.match(RAW_FONT_SIZE) || []).length;
  // Drop custom-property definitions (the legitimate home of a literal), then
  // count hex colour USAGES in what remains.
  const usages = src.replace(CUSTOM_PROP_DECL, '');
  const colours = (usages.match(HEX) || []).length + (usages.match(FUNC_COLOUR) || []).length;
  return { fontSizes, colours };
}

/** Totals across every stylesheet under root/src. */
export function scanRoot(root) {
  let fontSizes = 0;
  let colours = 0;
  for (const file of scssFiles(join(root, 'src'))) {
    const r = scanCss(readFileSync(file, 'utf8'));
    fontSizes += r.fontSizes;
    colours += r.colours;
  }
  return { fontSizes, colours };
}

/**
 * The pass/fail logic as a PURE function, so the test can plant a fault in each
 * mode — the whole-repo ratchet and a strict file — without touching disk.
 * @param {{fontSizes:number,colours:number}} total whole-repo totals (ratchet)
 * @param {Array<{rel:string,fontSizes:number,colours:number}>} strict per strict file
 * @returns {string[]} error messages; empty means pass.
 */
export function evaluate(total, strict) {
  const errors = [];
  // Mode 1 — ratchet: the whole repo may not drift above the baseline.
  if (total.fontSizes > BASELINE_FONT_SIZE_LITERALS) {
    errors.push(
      `raw font-size literals rose to ${total.fontSizes} (baseline ${BASELINE_FONT_SIZE_LITERALS}): ` +
        `use a scale token var(--t-*) / var(--text-*), or lower the baseline intentionally.`,
    );
  }
  if (total.colours > BASELINE_COLOUR_LITERALS) {
    errors.push(
      `raw colour literals rose to ${total.colours} (baseline ${BASELINE_COLOUR_LITERALS}): ` +
        `use a theme token var(--…), or lower the baseline intentionally.`,
    );
  }
  // Mode 2 — strict: the bar + nav-rail chrome must carry zero raw literals.
  for (const r of strict) {
    if (r.fontSizes > 0) {
      errors.push(`src/${r.rel} has ${r.fontSizes} raw font-size literal(s); the bar/nav chrome must use the --t-* scale (or a named size token).`);
    }
    if (r.colours > 0) {
      errors.push(`src/${r.rel} has ${r.colours} raw colour literal(s); the bar/nav chrome must use theme / chrome tokens (rgb(var(--rgb-*) / NN%) for tints).`);
    }
  }
  return errors;
}

function main() {
  const args = process.argv.slice(2);
  const rootFlag = args.indexOf('--root');
  const root = rootFlag >= 0 ? args[rootFlag + 1] : join(fileURLToPath(new URL('.', import.meta.url)), '..');
  const report = args.includes('--report');

  const total = scanRoot(root);
  const strict = STRICT_FILES.map((rel) => ({ rel, ...scanStrictFile(root, rel) }));

  console.log(
    `check-style-tokens: font-size literals ${total.fontSizes}/${BASELINE_FONT_SIZE_LITERALS}, ` +
      `colour literals ${total.colours}/${BASELINE_COLOUR_LITERALS}`,
  );
  for (const r of strict) {
    console.log(`check-style-tokens [strict]: src/${r.rel} — font-size ${r.fontSizes}/0, colour ${r.colours}/0`);
  }

  if (report) return;
  const errors = evaluate(total, strict);
  if (errors.length) {
    for (const e of errors) console.error(`  ✗ ${e}`);
    process.exit(1);
  }
  console.log('check-style-tokens: no new raw style literals (ratchet held, bar/nav strict clean).');
}

// CLI
const isMain = process.argv[1] && fileURLToPath(import.meta.url) === process.argv[1];
if (isMain) main();
