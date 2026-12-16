// Compile Navi's global stylesheet, then check TeamStarWolf-palette token values
// against the platform's canonical set, then run the checker's self-test.
//
// The canonical check-tokens.mjs is a flat CSS parser: it strips only /* */
// comments, so it cannot read src/styles.scss directly (SCSS // line comments
// corrupt selector attribution). So we compile first, with the SAME sass the
// Angular build uses (sass ships transitively with @angular/build; it is NOT a
// direct dependency and must not be added as one). The compiled file is a fresh,
// git-ignored artifact; a stale one is never read, and a failed compile stops
// the run before the comparison.
//
// Run: npm run check-tokens   (used by CI beside the style-token ratchet)
import { existsSync, rmSync, statSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";

const SCRIPTS = dirname(fileURLToPath(import.meta.url));
const REPO = dirname(SCRIPTS);
const SASS = join(REPO, "node_modules", "sass", "sass.js"); // transitive via @angular/build
const SRC = join(REPO, "src", "styles.scss");
const OUT = join(SCRIPTS, ".token-check.compiled.css"); // git-ignored
const CHECKER = join(SCRIPTS, "check-tokens.mjs");
const CONFIG = join(SCRIPTS, "token-map.json");

const die = (msg) => { console.error(`check-tokens: ${msg}`); process.exit(1); };

// 1. sass present? Name the missing binary loudly.
if (!existsSync(SASS))
  die(`sass compiler not found at ${SASS}. It ships transitively with @angular/build; run "npm ci" first.`);

// 2. Never check a stale output: remove it before compiling.
if (existsSync(OUT)) rmSync(OUT);

// 3. Compile fresh. A failed compile stops the run (the comparison never sees old bytes).
const compiled = spawnSync(process.execPath, [SASS, "--no-source-map", SRC, OUT], { stdio: "inherit" });
if (compiled.status !== 0)
  die(`sass failed to compile ${SRC} (exit ${compiled.status}); not running the comparison.`);

// 4. Guard an empty or truncated compile before trusting a green result.
if (!existsSync(OUT) || statSync(OUT).size === 0)
  die(`the compiled stylesheet ${OUT} is missing or empty after a sass run that reported success.`);

// 5. The value-parity comparison.
const compare = spawnSync(process.execPath, [CHECKER, "--consumer", CONFIG], { stdio: "inherit" });
if (compare.status !== 0) process.exit(compare.status || 1);

// 6. Then the checker's own self-test (both modes), so the check that guards the
//    palette is itself proven on every run.
const selfTest = spawnSync(process.execPath, [CHECKER, "--self-test"], { stdio: "inherit" });
process.exit(selfTest.status || 0);
