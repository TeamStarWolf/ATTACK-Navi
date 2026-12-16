// Compile Navi's global stylesheet AND the platform bar's component stylesheet,
// then check the TeamStarWolf-palette and platform-bar token values against the
// platform's canonical set, then run the checker's self-test.
//
// The canonical check-tokens.mjs is a flat CSS parser: it strips only /* */
// comments, so it cannot read SCSS directly (// line comments corrupt selector
// attribution). So we compile first, with the SAME sass the Angular build uses
// (sass ships transitively with @angular/build; it is NOT a direct dependency and
// must not be added as one). The compiled files are fresh, git-ignored artifacts;
// a stale one is never read, and a failed or empty compile stops the run before
// the comparison sees old bytes.
//
// Two stylesheets are compiled and listed in token-map.json's `styles`:
//   - the global stylesheet (src/styles.scss) — the four body-class palettes;
//   - the platform bar's component stylesheet — its :host (dark) and
//     :host-context(body.light-mode) (light) token blocks. The unconditional
//     :host also applies in light mode, so it is listed in BOTH themes'
//     selectors in token-map.json; the light override wins by specificity, but
//     an !important on a :host declaration would survive into light and must be
//     checked there too.
// NOTE: :host in token-map.json means the platform BAR's host, and nothing else.
// The checker reads every :host as the same element, so a second component that
// set tokens on its own :host would need its own map/run. To keep this run
// unambiguous, it fails loudly if the compiled GLOBAL stylesheet carries a :host
// selector (see step 3). The step reads Sass output, before Angular's view
// encapsulation rewrites :host to an attribute selector; the custom-property
// values are identical either way (shown once in the PR).
//
// Run: npm run check-tokens   (used by CI beside the style-token ratchet)
import { existsSync, rmSync, statSync, readFileSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPTS = dirname(fileURLToPath(import.meta.url));
const REPO = dirname(SCRIPTS);
const SASS = join(REPO, "node_modules", "sass", "sass.js"); // transitive via @angular/build
const CHECKER = join(SCRIPTS, "check-tokens.mjs");
const CONFIG = join(SCRIPTS, "token-map.json");
const GLOBAL_SRC = join(REPO, "src", "styles.scss");
const GLOBAL_OUT = join(SCRIPTS, ".token-check.compiled.css"); // git-ignored
const BAR_SRC = join(REPO, "src", "app", "components", "platform-bar", "platform-bar.component.scss");
const BAR_OUT = join(SCRIPTS, ".token-check.bar.compiled.css"); // git-ignored

const die = (msg) => { console.error(`check-tokens: ${msg}`); process.exit(1); };

// Compile one SCSS source to CSS, loudly. Never read a stale output; a failed or
// empty compile stops the run before the comparison sees old bytes.
const compile = (src, out, label) => {
  if (existsSync(out)) rmSync(out);
  const r = spawnSync(process.execPath, [SASS, "--no-source-map", src, out], { stdio: "inherit" });
  if (r.error) die(`could not run sass for the ${label} stylesheet: ${r.error.message}`);
  if (r.status !== 0) die(`sass failed to compile ${src} (exit ${r.status}); not running the comparison.`);
  if (!existsSync(out) || statSync(out).size === 0)
    die(`the compiled ${label} stylesheet ${out} is missing or empty after a sass run that reported success.`);
};

// 1. sass present? Name the missing binary loudly.
if (!existsSync(SASS))
  die(`sass compiler not found at ${SASS}. It ships transitively with @angular/build; run "npm ci" first.`);

// 2. Compile the global stylesheet and the platform bar's, fresh.
compile(GLOBAL_SRC, GLOBAL_OUT, "global");
compile(BAR_SRC, BAR_OUT, "platform-bar");

// 3. Guard: :host in the map is the platform bar's host only. The checker reads
//    every :host as one element, so a :host in the GLOBAL stylesheet would be
//    conflated with the bar's. Fail if the compiled global carries a :host
//    selector. (Strip /* */ comments first — the global's prose mentions
//    :host-context, and sass has already stripped the // line comments.)
const globalNoComments = readFileSync(GLOBAL_OUT, "utf8").replace(/\/\*[\s\S]*?\*\//g, "");
if (/:host\b/.test(globalNoComments))
  die(`the global stylesheet compiled to CSS that contains a :host selector. :host in token-map.json means the platform bar's host only; another component that sets tokens on its own :host needs its own map.`);

// 4. The value-parity comparison.
const compare = spawnSync(process.execPath, [CHECKER, "--consumer", CONFIG], { stdio: "inherit" });
if (compare.error) die(`could not run the comparison: ${compare.error.message}`);
if (compare.status !== 0) process.exit(compare.status ?? 1);

// 5. Then the checker's own self-test, so the check that guards the palette is
//    itself proven on every run. In this repo only the consumer self-test runs:
//    there is no public/tokens.css, so the checker skips the reference-build
//    (local-rule) self-test. A signal-killed child reports status null, so treat
//    anything but an explicit 0 as failure (not `status || 0`, which passes on null).
const selfTest = spawnSync(process.execPath, [CHECKER, "--self-test"], { stdio: "inherit" });
if (selfTest.error) die(`could not run the self-test: ${selfTest.error.message}`);
if (selfTest.status !== 0) process.exit(selfTest.status ?? 1);
process.exit(0);
