# Changelog

All notable changes to ATT&CK-Navi are documented here.

## Unreleased

### Changed
- **The project's display name is ATT&CK-Navi.** Headings, prose, the page title,
  the web manifest name, the welcome dialog, export footers and signatures (HTML,
  PDF and PNG reports, Sigma, YARA, Suricata, Zeek, STIX, emulation plans and
  Navigator layers) now read "ATT&CK-Navi" instead of "ATTACK-Navi",
  "ATT&CK Navi" or "ATTACK Navi". The repository slug is unchanged:
  `TeamStarWolf/ATTACK-Navi`, the Pages URL `teamstarwolf.github.io/ATTACK-Navi/`,
  the `--base-href`, the package and project names, file paths, storage keys and
  the proxy's `X-Requested-With: ATTACK-Navi` value all stay as they were.
  Navigator layers exported before the rename ("Exported from ATT&CK Navi") are
  still recognised as this app's own on import. The README banner is the owner's
  ATT&CK NAVI logo again, now at `assets/brand/attack-navi-banner.png`.
- **Elastic, Splunk and mdecrevoisier Sigma rule counts come from the rule bodies,
  as a pinned build-time snapshot.** These three sources used to list GitHub trees
  and read technique ids from file names, which carry none, so their lenses were
  always empty. `scripts/build-rule-coverage-snapshot.mjs` now reads the rules
  themselves (Elastic `[[rule.threat.technique]]` ids, Splunk `mitre_attack_id`,
  mdecrevoisier `attack.tNNNN` tags) from each repository's tarball at a pinned
  commit and writes `src/assets/data/rule-coverage-snapshot.json` (2,131 Elastic
  rules naming 446 technique and sub-technique ids, 2,169 Splunk detections naming
  396, 353 mdecrevoisier rules naming 125, at the 2026-10-21 pins). The monthly `refresh-data.yml` moves
  the pins and rebuilds it. The Elastic and Splunk lenses now show counts, the
  drawer's community Sigma list shows rule titles linked to the file at the pinned
  commit, and the data-health view names the commit and dates. The counts are
  reference data about public repositories, not what runs in an environment. No
  request goes to `api.github.com` for these three any more.
- **edoardogerosa/sentinel-attack retired.** The upstream removed every rule on
  2024-11-28; the source is marked withdrawn upstream (like CIS Controls) and makes
  no request.
- **The Elastic and Splunk lenses, the dashboard and the docs describe the rule
  snapshot.** The two lenses' formula and "what zero means" lines (legend and lens
  card) no longer speak of file paths in a tree listing: they count the rules whose
  bodies name the technique or a sub-technique at the pinned commit, and an empty
  lens means no such rule or a snapshot that did not load, which the banner names.
  The dashboard's Data Health rows use the source inventory's names, "Elastic
  detection-rules (pinned snapshot)" and "Splunk security_content (pinned
  snapshot)", with the pinned commit in a loaded row's tooltip, and its Detection
  Content cards read "rule links", with a note that they add up per-technique
  counts (a rule naming two techniques counts twice). The technique drawer's Rule
  sources section lists Elastic and Splunk rule names with pinned permalinks as
  well as the mdecrevoisier ones. `docs/HEATMAPS.md`, `docs/SERVICES.md` (with the
  upstream licences, including the MIT-derived rules Elastic's `NOTICE.txt` names),
  `docs/STARRED-PROJECT-INTEGRATION-ANALYSIS.md` (sentinel-attack no longer a
  candidate), `docs/CONFIGURATION.md` (what `api.github.com` is still used for),
  `QUICKSTART.md` (the drawer's Rule sources section; the GitHub rate limit no longer
  zeroes Elastic, Splunk or community Sigma) and `WORKFLOWS.md` (the detection lenses
  and the drawer) follow.
- **Bundled ATT&CK moved to v20.1 and the CTID F3 Fraud Framework to 1.3** (from
  19.2 / 1.2; release files from `mitre-attack/attack-stix-data` and
  `center-for-threat-informed-defense/fight-fraud-framework`). Enterprise gains 5
  techniques and 4 sub-techniques (706 live), ICS is +7 net (104 live; 2 newly
  deprecated — T0807 "Command-Line Interface", T0853 "Scripting"), Mobile is +1
  (T1476, undeprecated and renamed); groups 176 -> 178, enterprise software
  825 -> 842, enterprise mitigations unchanged at 44. F3 1.3 removes F1025 and its
  sub-techniques, T1585/.004, T1598 and T1660, renames F1021, F1047.001 and
  F1047.002, and adds 23 ids; the synced `fraud-f3-matrix` layer (written against
  F3 1.1) leaves 7 of its ids uncolored on the F3 matrix (F1025 and its three
  sub-techniques, T1660, T1585 and T1598) until the library updates and the app
  re-syncs. MITRE dates v20.1 to 2026-10-13; the GitHub release and the
  `x-mitre-collection` objects are dated 2026-11-05. README and `docs/FACTS.md`
  version rows, the curated layers' bundled metadata, `library-sync.json`, the
  bundled version constants and the data-currency specs move with it; the Lylat
  mission layers are unchanged (their ids all resolve in 20.1).
- **Bundled ICS and Mobile ATT&CK moved to v19.2**, matching the Enterprise
  snapshot (release files from `mitre-attack/attack-stix-data`), and the bundled
  CTID F3 snapshot moved to 1.2. ICS 19.2 adds 23 techniques (the T0843/T0846/T0873
  sub-techniques and the T1691-T1695 families) and retires 9 (T0803, T0804, T0805,
  T0812, T0839, T0855, T0856, T0857, T0891); Mobile 19.2 is a label-only change.
  `scripts/validate-curated-threat-layers.mjs` and a unit spec now assert that the
  three ATT&CK domains ship one release and that README's data table matches.
- **Lylat mission layers resolved against ATT&CK 19.2.** The new
  `scripts/normalize-lylat-layers.mjs` follows retired ids through the STIX
  revoked-by chain (T1070.001 -> T1685.005, T1562.002 -> T1685.001,
  T1656 -> T1684.001, T0855 -> T1692.001), derives tactic slugs from
  `kill_chain_phases` (pre-v19 `defense-evasion` -> `stealth` / `defense-impairment`),
  and regenerates the per-domain coverage layers and the Lylat Mission Coverage
  picker layer (now 108 techniques). The validator checks every manifest and
  vendored layer against the bundled snapshots, and the library-layer counts in
  the docs now match the 37-entry manifest.
- **New default heatmap: Unified Coverage.** The matrix now opens on the
  repo-wide `unified` composite (mitigation coverage + Sigma/CAR detection +
  Atomic validation + D3FEND + KEV exposure) instead of mitigation-only
  `coverage`, so the first thing you see is how richly each ATT&CK technique is
  covered across the whole library. Existing `?heat=coverage` links still work,
  and `coverage` remains selectable in the heatmap menu.
- **Recolored Unified Coverage** off the red→amber→green risk ramp onto an
  ATT&CK-brand navy → sky → violet ramp (dim = thinly covered/exposed, bright =
  strongly covered), across the cell renderer, minimap, and legend; relabeled
  "Unified Risk" → "Unified Coverage." Colorblind-safe viridis mode unchanged.

## v0.10.0 — Clean Professional Makeover, Fraud Domain & CTEM (2026-08-16)

### The new look: Clean Professional
- **Full UI makeover** — a light-first, zinc-neutral design system across every
  workspace. Inter typography, a 210px labeled sidebar (icons + names, no more
  guessing), a flat 54px toolbar, and crisp 8px-radius technique cells on a
  clean matrix card.
- **Light mode is now the default** for new users; your stored theme choice
  still wins. Tactic identity moved from heavy colored headers to a subtle
  3px color strip on neutral headers — the heatmap is the star, not the chrome.
- **Navy purge** — four detox rounds (~2,400 hardcoded colors migrated to
  design tokens) eliminated every remnant of the old navy/glass theme:
  panel chrome, sidebar drawer, dashboard, tooltips, scrollbars, and the
  glass-gradient utility layer are all flat token surfaces now.

### Every tab verified readable, both themes
- An automated review tool (`tools/theme-contrast-sweep.mjs`) loads all 46
  routes in both themes and runs a leftover-navy detector plus an axe
  color-contrast scan: **0 contrast failures across all 92 page/theme
  combinations**.
- Dozens of fixes along the way: white-alpha text invisible in light mode,
  opacity-washed labels, dark-palette literals on white widgets, group colors
  used as text (campaign chips now carry a color swatch instead), and
  black-on-accent active tabs.

### F3 Fraud Framework (4th domain)
- CTID's **F3 Fraud Framework** joins Enterprise, ICS, and Mobile as a full
  domain: 123 fraud techniques across 8 tactics, loaded live from the
  Center for Threat-Informed Defense with a bundled snapshot fallback,
  covered by the monthly data-refresh automation.

### CTEM program board
- New **Exposure → CTEM** page maps your live program data onto Gartner's
  five Continuous Threat Exposure Management stages (Scoping, Discovery,
  Prioritization, Validation, Mobilization) — every metric computed from
  real services (assets, KEV exposure, CVE mappings, implementation
  statuses, validation runs, snapshots) with deep links into the relevant
  workspace. The stage framing is labeled as curated.

### Engineering
- **Angular 21** (from 19) — two major versions, zero regressions.
- Theme/contrast sweep kept as a maintained tool; visual regression
  baselines refreshed. 663 unit / 29 e2e / 6 visual tests green.

## v0.9.0 — Instant Loading, Accessibility & Analyst Quality-of-Life (2026-08-16)

### Performance & data freshness
- **Bundled-first loading** — first visit paints instantly from the shipped
  ATT&CK snapshot, then refreshes from MITRE live in the background. Errors
  surface only if both sources fail.
- **Monthly data-refresh automation** — a scheduled workflow regenerates the
  three ATT&CK STIX snapshots and the CVE2CAPEC-derived CVE→ATT&CK asset
  (271k+ CVEs) and opens a PR, so bundled data can no longer silently age.

### Accessibility (WCAG 2.1 AA)
- **Zero axe-core violations** across matrix, workspaces, intel, and export
  hub in both themes (previously 900+ flagged nodes, criticals included).
- **Light mode heatmap restored** — light theme had silently disabled all
  heatmap colors for years, rendering every cell white. Cells now keep their
  data colors in both themes, with per-cell text computed for WCAG contrast.
- **Colorblind-safe heatmap mode** (Settings → Display) — viridis sequential
  ramps + Okabe-Ito status colors across all 31 modes; the legend mirrors it.
- Contrast fixes throughout: tactic headers, count badges, coverage pills,
  hint text, version badge, active tabs, and the default coverage ramp's
  dead-zone orange (where neither black nor white text could pass).
- The matrix is a labeled region of button cells (the old role="grid"
  declared 887 gridcells with no row structure).

### Analyst quality-of-life
- **Command palette learns** — frecency-ranked results, recent destinations
  on empty open, and visible match highlighting.
- **Full workspace export/import** — every data set you build (assessments,
  controls, snapshots, watchlist, tags, custom entities, views, preferences)
  as one portable JSON from the Export Hub. API keys are never included.
- **Mobile matrix** — below 768px the grid becomes a stacked single-column
  document with sticky tactic labels and touch-sized cells.
- **Navigator layer round-trips** — exports carry exact per-mitigation
  statuses and analyst notes in layer metadata; re-importing restores them
  losslessly. Foreign layers' comments become notes without overwriting
  existing ones.
- Sidebar jump index scrolls smoothly (honoring reduced-motion preference).

### Engineering
- Visual regression suite (6 surfaces × both themes) via Playwright
  screenshots; e2e runs green in CI (~7 min) against a SW-free static build.
- Deep-link boot race fixed: the URL writer could cancel an in-flight lazy
  navigation on slow devices, bouncing shared links to the matrix.
- Design tokens power the nav rail, matrix chrome, palette trigger, legend,
  export hub, and cell badges — light-mode forks deleted.
- README screenshots re-captured from the current UI; docs aligned with the
  router architecture end to end.

## v0.8.0 — Navigation Overhaul & Data Accuracy (2026-08-15)

### The big one: real navigation
- **Angular Router adopted (hash routing)** — every one of the 44 former overlay
  panels is now a routed page with a bookmarkable URL, working back/forward, and
  per-workspace lazy loading. Legacy share links (`#tech=T1059`, filter-key
  hashes, `#import=` collection links) are migrated transparently at startup.
- **9 workspaces** — Matrix, Dashboard, Intel, Detect, Exposure, Coverage,
  Library, Reports, Settings — each with a tab bar carrying its destinations.
  The pre-router "library view mode" became the Library ▸ Workbench tab.
- **Nav rail redesigned** — 44 emoji buttons with 8px labels became 10 workspace
  links with SVG icons and legible labels. Mobile bottom bar now includes Help
  and Settings.
- **Toolbar slimmed** — matrix-scoped controls (searches, filters, heatmap
  picker) moved onto the matrix page; the 14-item export menu became the
  Reports ▸ Export Hub card grid; one global search box opens the command
  palette.
- **Command palette (Ctrl+K)** — searches entities *and* commands: "Go to" any
  of the 44 destinations (old names still match) and actions (exports, theme,
  clear filters, share, help).
- **One keyboard listener** — shortcuts defined once in `models/shortcuts.ts`,
  implemented by `HotkeysService`, rendered by the help overlay (`?`). Modifier
  combos now work while typing in inputs.
- **Sidebar jump index** — the 48 detail sections are reachable through a sticky
  grouped index; sections start collapsed except the core technique profile.
  Hand-curated sections carry a visible "curated" chip.
- **Performance** — initial bundle 2.2 MB → ~1.0 MB raw; service worker now
  caches lazy chunks on demand instead of prefetching everything.

### Data accuracy
- Removed two CAR analytics that do not exist upstream (CAR-2022-06-001,
  CAR-2023-01-001) and the entire hardcoded Atomic test table (21 of 27
  spot-checked names were not in the upstream index) — Atomic details now come
  only from live per-technique YAML and Red Canary's published counts.
- D3FEND bundled seed is provenance-stamped as a curated fallback; the live
  ontology API always wins.

### Infrastructure
- Playwright e2e suite (29 tests) now gates every deploy in CI.
- Initial-bundle budget ratcheted from 3 MB warn to 1.2 MB warn / 2 MB error.

## v0.7.0 — Reliability & Infrastructure (2026-04-17)

### New Features
- **Technique of the Day** — Toolbar button (🎯) highlights a daily rotating technique seeded from the calendar date; click to select and open its sidebar
- **Helm chart documentation** — `docs/HELM.md` covers all chart values, ingress setup, resource sizing, backend proxy configuration, and upgrade commands

### Test Coverage Fixes
- **ExploitdbService spec** — Fixed `triggerLoad()` / `triggerLoadError()` helpers to call `loadOnDemand()` before emitting to ensure the lazy-init HTTP subscription is registered
- **NucleiService spec** — Same lazy-init fix: `loadOnDemand()` added to trigger helpers
- **ElasticService spec** — Updated URL constant from pre-built Navigator layer to GitHub tree endpoint (`/git/trees/main`); updated live-load smoke test to use tree format
- **SplunkContentService spec** — Updated URL constant from pre-built Navigator layer to GitHub tree endpoint (`/git/trees/develop`); updated live-load smoke test to use tree format
- **DataHealthComponent spec** — Added provider mocks for 9 new services; updated dot-count assertions from 15 to 24

### Infrastructure
- **Docker CI** — `.github/workflows/docker.yml` builds the production image and smoke-tests nginx (HTTP 200 on root) on every push touching `Dockerfile`, `src/**`, or `package*.json`
- **Dockerfile fix** — Replaced `npm ci` with `rm -f package-lock.json && npm install` to work around stale peer-dependency lock
- **Deploy workflow** — Removed stale `package-lock.json`; upgraded `upload-pages-artifact` to `@v4`

### Code Quality
- **Nav-rail component** — Extracted 2,311-char inline template and 6,546-char inline styles to separate `.html` / `.scss` files; component file reduced from 13,584 to 4,776 chars

---

## v0.6.0 — Data Enrichment Expansion (2026)

### New Integrations
- **ExploitDB** — Live cross-reference of ExploitDB CVE entries to ATT&CK techniques
- **Nuclei Templates** — GitHub tree scan of nuclei-templates; CVE-tagged templates mapped to ATT&CK
- **EPSS Scores** — EPSS probability scores for CVEs in the technique sidebar
- **CISA KEV** — Known Exploited Vulnerabilities indicator on technique and CVE views
- **NVD Bulk** — Bulk NVD data loader for enriched CVE detail
- **CVE2CAPEC** — Automated CVE-to-CAPEC mapping enrichment
- **PoC Exploits** — PoC-in-GitHub cross-reference per CVE
- **EVTX Samples** — EVTX sample correlation via evtx-attack-samples
- **Sentinel Rules** — Microsoft Sentinel analytics rule count per technique
- **Anthropic Skills** — Anthropic Claude skill templates mapped to techniques
- **ThreatHunter Playbook** — MITRE ThreatHunter-Playbook entries per technique

### Components
- **Data Health ribbon** — Status dots for all 24 data sources with live load indicators and last-refreshed timestamp
- **Coverage analytics** — `covered$` and `total$` observables on every enrichment service for matrix saturation display

---

## v0.5.0 — Detection Coverage (2026)

### New Features
- **Elastic Rules** — GitHub tree scan for Elastic detection-rules `rules/*.toml`; technique IDs extracted from filenames
- **Splunk Content** — GitHub tree scan for Splunk security_content `detections/*.yml`; technique IDs extracted
- **Matrix Zoom** — Viewport-fit zoom button for full-matrix overview
- **Print Stylesheet** — Optimized `@media print` styles for exporting matrix views
- **Technique Count Badges** — ATT&CK tactic headers show technique counts
- **Share Technique** — "Share this technique" URL generation with pre-selected technique in hash state
- **Changelog Panel** — Auto-update notification when newer version is detected

---

## v0.4.0 — Coverage Mapping (2026)

### New Features
- **CAR Analytics** — MITRE Cyber Analytics Repository rule mapping per technique
- **D3FEND** — MITRE D3FEND countermeasure mapping
- **VERIS** — VERIS community database mapping
- **Cloud Controls** — Cloud security control framework mapping
- **CRI Profile** — Cyber Risk Institute profile mapping
- **Copy as Markdown** — Technique detail sidebar copy-to-clipboard as formatted Markdown
- **CSV Import** — Bulk implementation status upload via Navigator-format CSV

---

## v0.3.0 — Compliance & Intelligence (2026)

### New Features
- **NIST 800-53** — ATT&CK-to-NIST control mapping panel
- **CAPEC** — Common Attack Pattern Enumeration and Classification integration
- **MISP Galaxy** — MISP Galaxy cluster mapping
- **ATT&CK CVE** — MITRE ATT&CK CVE mappings cross-referenced to techniques
- **Actor Compare** — Side-by-side threat actor technique comparison panel
- **Kill Chain** — Unified kill chain visualization panel

---

## v0.2.0 — Threat Intelligence & Atomic Testing (2026)

### New Features
- **Sigma Rules** — Sigma rule count per technique from SigmaHQ/sigma
- **Atomic Red Team** — Atomic Red Team test count per technique
- **OpenCTI** — OpenCTI threat intelligence platform proxy integration
- **Scenario Builder** — Attack scenario planning panel
- **Graph View** — Technique relationship graph panel
- **Risk Matrix** — Risk scoring matrix panel
- **Campaign Timeline** — ATT&CK campaign browser with timeline view

---

## v0.1.0 — Initial Release (2026)

### Features

- **Matrix** — Interactive ATT&CK matrix with Enterprise, Mobile, and ICS domain support
- **Heatmaps** — 24+ heatmap modes (coverage, exposure, detection, compliance, risk)
- **Sidebar** — Per-technique detail panel with mitigations, groups, software, CVEs, and detection rules
- **Threat Intelligence** — MISP and OpenCTI integration via optional backend proxy
- **CVE/Exposure** — NVD, KEV, EPSS, ExploitDB, and Nuclei correlation
- **Detection** — Sigma, Elastic, Splunk, Atomic Red Team, and CAR rule mapping
- **Compliance** — NIST 800-53, CIS Controls, D3FEND, and CRI Profile mapping
- **Export** — HTML reports, PDF reports, XLSX, CSV, ATT&CK Navigator layers, and matrix PNG
- **Panels** — Dashboard, analytics, priority, gap view, risk matrix, scenario, roadmap, what-if, and more
- **PWA** — Service worker for offline-capable deployment
- **GitHub Pages** — Automated deployment workflow
