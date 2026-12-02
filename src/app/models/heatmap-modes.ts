// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
// Type-only: FilterService imports HEATMAP_MODES from here to validate URL params,
// so this must not become a runtime import cycle. lens-sources.ts has no
// runtime imports of its own, so the one runtime import below is cycle-free.
import type { HeatmapMode } from '../services/filter.service';
import type { AttackDomain } from '../services/data.service';
import type { ReferenceDefenseSignals } from '../services/enrichment.service';
import type { Technique } from './technique';
// reference-depth has no imports of its own, so this runtime import is cycle-free.
import { type ReferenceDepthInputs, referenceDepthScore } from './reference-depth';
import type { PostureBucket, PostureState, PostureSubState, ProofScope } from './posture/posture.types';
import { LENS_SOURCES, domainLabel, type LensSourceId } from './lens-sources';
// Registry-hosted lenses (P2-13). posture-vocabulary and posture-ramp import
// only types from this file, so these runtime imports are cycle-free too.
import { lensLabel } from './posture/posture-vocabulary';
import { postureColor, postureProject, postureRampStops } from './posture/posture-ramp';
// partial-cause imports only types from posture.types, so this runtime import is cycle-free.
import { PARTIAL_CAUSES_FORMULA } from './posture/partial-cause';
// P2-14: the Proven and Covered lenses, and the status and controls lenses
// re-derived through PostureService (lens-ramps.ts imports only types from here).
import {
  type LensLegendStop, controlsColor, controlsLegendStops, controlsProject, coveredColor, coveredLegendStops,
  coveredProject, provenColor, provenLegendStops, provenProject, rampStopsOf, statusColor, statusLegendStops,
  statusProject,
} from './posture/lens-ramps';
import type { ImplView } from '../services/posture-adapters';

/**
 * The rung or dimension a lens's numbers belong to (product plan 4.1).
 * Known, Covered and Proven are the posture rungs; Threat (how much
 * adversaries care) and Exposure (reachable in your estate) are separate
 * dimensions that are never posture rungs, so they are named as such here
 * rather than being forced onto a rung. Mixed is the Posture lens's: each
 * cell shows its own rung (plan 'rung: mixed', P2-13).
 */
export type LensRung = 'Known' | 'Covered' | 'Proven' | 'Threat' | 'Exposure' | 'Mixed';

/** The qualifier a Covered lens always carries (4.1). */
export type CoveredQualifier = 'self-attested' | 'range';

/**
 * How the cell renderer maps a score onto the ramp's stops:
 * - absolute: the score indexes the stops directly (last stop = that count or more);
 * - relative: 0 takes the first stop, other scores are shaded by their share of
 *   the highest score in the loaded domain (quartiles);
 * - threshold: fixed numeric bands, as labelled;
 * - categorical: one colour per state.
 */
export type LensScale = 'absolute' | 'relative' | 'threshold' | 'categorical';

export interface LensRampStop {
  readonly color: string;
  readonly label: string;
}

export interface LensRamp {
  readonly scale: LensScale;
  /** Same colours, in the same order, as the cell renderer (technique-cell) paints. */
  readonly stops: readonly LensRampStop[];
}

/** One technique's projection on a registry-hosted lens (§2.5). */
export interface LensCell {
  readonly score: number;
  readonly bucket?: PostureBucket;
  readonly subStates?: readonly PostureSubState[];
  readonly proofScope?: ProofScope | null;
  readonly implStop?: string;
  /** The cell's words for aria-label and tooltip, when the lens names them (P2-14); else the posture label. */
  readonly label?: string;
}

/** What a registry-hosted lens may read to project and colour a technique (§2.5). */
export interface LensContext {
  /** PostureService.stateFor. */
  readonly posture: (t: Technique) => PostureState;
  /** The Known booleans (EnrichmentService.referenceDefenseSignals). */
  readonly known: (t: Technique) => ReferenceDefenseSignals;
  /** The saturating Known counts Reference depth scores (reference-depth.ts). */
  readonly knownCounts: (t: Technique) => ReferenceDepthInputs;
  /** PostureService.implViewFor: the guarded best mitigation status (P2-14; the status lens). */
  readonly implView: (t: Technique) => ImplView;
  readonly theme: 'dark' | 'light';
  /** The technique cell passes the setting; the minimap passes false (today's behaviour). */
  readonly colorblindSafe: boolean;
}

export interface HeatmapModeDef {
  value: HeatmapMode;
  /** Menu label. Plain text: no emoji. */
  label: string;
  /** Short name for the trigger button (replaces the old 27-branch ternary). */
  short: string;
  group: 'Coverage & Posture' | 'Threat Landscape' | 'Vulnerabilities' | 'Detections' | 'Frameworks';
  /** The one question this lens answers, as the legend title states it. */
  question: string;
  rung: LensRung;
  /** Present exactly when rung is 'Covered'. */
  qualifier?: CoveredQualifier;
  /** How a technique's score is computed today, in words. */
  formula: string;
  /** The domains whose data this lens's sources actually cover. */
  domains: readonly AttackDomain[];
  /** Ids into the source inventory (lens-sources.ts). */
  sources: readonly LensSourceId[];
  /** What a zero (or blank, or lowest band) means for this lens. */
  zeroMeaning: string;
  ramp: LensRamp;
  /**
   * Why the lens has no data outside its domains, when naming its sources
   * would not say it (the lens is about one framework's own ids). Without it,
   * the reason names the sources and the domains they cover.
   */
  domainNote?: string;
  /**
   * Registry-hosted lenses only (P2-13). Absent: the legacy matrix
   * switchboard scores the lens and the cell, minimap and legend each hold
   * its colours.
   */
  project?: (ctx: LensContext, t: Technique) => LensCell;
  /** One colour function for the cell, the minimap and the legend; present exactly when `project` is. */
  color?: (cell: LensCell, ctx: Pick<LensContext, 'theme' | 'colorblindSafe'>) => string;
  /**
   * Registry-hosted lenses other than Posture (P2-14): the legend's stops in a
   * theme, filled by the same colour function. Absent on Posture, whose legend
   * is postureLegendStops.
   */
  legend?: (theme: 'dark' | 'light') => readonly LensLegendStop[];
}

/** The registry entry type under its Phase 2 name (§2.5). */
export type LensDefinition = HeatmapModeDef;

const RELATIVE_LABELS = ['<25%', '25-49%', '50-74%', '75-100%'] as const;

/** A relative ramp: zero stop plus the renderer's four quartile colours. */
function relative(zero: string, colors: readonly [string, string, string, string], zeroLabel = '0'): LensRamp {
  return {
    scale: 'relative',
    stops: [{ color: zero, label: zeroLabel }, ...colors.map((color, i) => ({ color, label: RELATIVE_LABELS[i] }))],
  };
}

function stops(scale: LensScale, pairs: ReadonlyArray<readonly [string, string]>): LensRamp {
  return { scale, stops: pairs.map(([color, label]) => ({ color, label })) };
}

// ─── Reference depth (heat=unified) in the registry (P2-15, E2.2-c) ────────
//
// The six bands of the 0-100 Reference depth score. Each band is an inclusive
// upper bound, the ATT&CK-brand colour and the colorblind-safe 6-stop viridis
// colour (monotonic luminance keeps low to high readable). They are the values
// TechniqueCellComponent.computeUnifiedColor painted (both branches) and that
// the minimap's threshold copy in MatrixComponent.getCellColor painted (brand
// colours only) before P2-15; both now call referenceDepthColor.
const REFERENCE_DEPTH_STOPS: ReadonlyArray<{ readonly max: number; readonly color: string; readonly safe: string; readonly label: string }> = [
  { max: 15, color: '#0e1b30', safe: '#440154', label: '0-15' },
  { max: 30, color: '#143a5c', safe: '#414487', label: '16-30' },
  { max: 50, color: '#1f6aa8', safe: '#2a788e', label: '31-50' },
  { max: 65, color: '#2f95d8', safe: '#22a884', label: '51-65' },
  { max: 80, color: '#38bdf8', safe: '#7ad151', label: '66-80' },
  { max: 100, color: '#a78bfa', safe: '#fde725', label: '81-100' },
];

/** One score inside each Reference depth band, in ramp order (each band's upper bound): the legend colours its stops with these. */
export const REFERENCE_DEPTH_STOP_SCORES: readonly number[] = REFERENCE_DEPTH_STOPS.map((b) => b.max);

/** The Reference depth lens's projection (§2.5 `project`): the 0-100 score of the technique's saturating Known counts. */
export function referenceDepthProject(ctx: Pick<LensContext, 'knownCounts'>, t: Technique): LensCell {
  return { score: referenceDepthScore(ctx.knownCounts(t)) };
}

/**
 * The Reference depth lens's colour (§2.5 `color`): the band the score falls
 * in, viridis when `colorblindSafe` is on. Low = little reference material
 * mapped, high = deep; a Known-rung number, not a statement about deployed
 * defence. The theme does not change it. A score above 100 or not a number
 * takes the top band, as both pre-registry copies did.
 */
export function referenceDepthColor(cell: LensCell, ctx: Pick<LensContext, 'theme' | 'colorblindSafe'>): string {
  const band = REFERENCE_DEPTH_STOPS.find((b) => cell.score <= b.max) ?? REFERENCE_DEPTH_STOPS[REFERENCE_DEPTH_STOPS.length - 1];
  return ctx.colorblindSafe ? band.safe : band.color;
}

const ALL_ATTACK: readonly AttackDomain[] = ['enterprise', 'ics', 'mobile'];
const ENTERPRISE: readonly AttackDomain[] = ['enterprise'];
const ALL_DOMAINS: readonly AttackDomain[] = ['enterprise', 'ics', 'mobile', 'f3'];

/**
 * Single source of truth for every heatmap mode. The heatmap dropdown, the
 * trigger-button label, mode cycling and the legend all read from this list;
 * adding a mode here (plus its scoring and colour) is the only registry edit.
 *
 * Labels follow the Known / Covered / Proven vocabulary (plan 4.1, E1.1): a
 * lens built from reference data says 'mapped', 'available' or 'reference
 * depth', never 'coverage'. The `value` ids are the heat= URL values and never
 * change, so old links keep working.
 */
export const HEATMAP_MODES: readonly HeatmapModeDef[] = [
  // Coverage & Posture
  { value: 'coverage', label: 'Mitigations mapped', short: 'Mitigations mapped', group: 'Coverage & Posture',
    question: 'How many ATT&CK mitigations are mapped to this technique?',
    rung: 'Known',
    formula: 'Count of ATT&CK mitigation relationships to the technique in the loaded bundle; 4 or more share the top colour. The colours follow the heatmap colour theme in Settings.',
    domains: ALL_ATTACK, sources: ['attack-bundle'],
    zeroMeaning: 'No mitigation is mapped in this ATT&CK release. Not known to us, not safe.',
    ramp: stops('absolute', [['#d32f2f', '0'], ['#b45309', '1'], ['#f9a825', '2'], ['#558b2f', '3'], ['#1b5e20', '4+']]) },
  { value: 'status', label: 'Status', short: 'Status', group: 'Coverage & Posture',
    question: 'What implementation status have you recorded for the mitigations of this technique?',
    rung: 'Covered', qualifier: 'self-attested',
    formula: 'The best status you set on any ATT&CK mitigation mapped to the technique, or on the technique itself: implemented, then in progress, then planned, then not started. A mitigation mapped to more techniques than the breadth threshold in Settings (15 by default) counts as partial, so a technique implemented only through such broad mitigations shows "implemented, partial via" the mitigation; confirming the technique makes it implemented.',
    domains: ALL_ATTACK, sources: ['attack-bundle', 'workspace-local'],
    zeroMeaning: 'No status is recorded for any mapped mitigation. Not known to us, not safe.',
    ramp: { scale: 'categorical', stops: rampStopsOf(statusLegendStops) },
    project: statusProject, color: statusColor, legend: statusLegendStops },
  { value: 'controls', label: 'Controls', short: 'Controls', group: 'Coverage & Posture',
    question: 'Which techniques do the security controls you declared address?',
    rung: 'Covered', qualifier: 'self-attested',
    formula: 'Covered (self-attested) when an implemented control you declared lists an ATT&CK mitigation mapped to the technique; partial when every such mitigation is mapped to more techniques than the breadth threshold in Settings (15 by default); planned when only planned controls do.',
    domains: ALL_ATTACK, sources: ['attack-bundle', 'workspace-local'],
    zeroMeaning: 'No declared control reaches this technique. Not known to us, not safe.',
    ramp: { scale: 'categorical', stops: rampStopsOf(controlsLegendStops) },
    project: controlsProject, color: controlsColor, legend: controlsLegendStops },
  { value: 'unified', label: 'Reference depth', short: 'Reference depth', group: 'Coverage & Posture',
    question: 'How much defensive reference material is mapped to this technique, across frameworks?',
    rung: 'Known',
    formula: 'Weighted 0-100, rescaled from mitigations 15 (full at 4), Sigma and CAR content 20 (full at 5), control-framework mappings 15 (full at 4), D3FEND 10 (full at 2) and Atomic tests 10 (full at 3). Threat-side signals (groups, software, campaigns, KEV) are not inputs; the Threat lenses show them.',
    domains: ENTERPRISE,
    sources: ['attack-bundle', 'sigmahq', 'car', 'car-seed', 'ctid-nist-800-53', 'ctid-cri', 'cis-controls', 'ctid-csa-ccm', 'ctid-m365', 'd3fend-seed', 'atomic'],
    zeroMeaning: 'A low band means little reference material is mapped. Not known to us, not safe.',
    ramp: stops('threshold', REFERENCE_DEPTH_STOPS.map((b) => [b.color, b.label] as const)),
    project: referenceDepthProject, color: referenceDepthColor },
  { value: 'library', label: 'Library Layer', short: 'Library', group: 'Coverage & Posture',
    question: 'How does the active layer score this technique?',
    rung: 'Known',
    formula: 'The score from your imported layer when one is loaded, otherwise from the selected TeamStarWolf library layer; shaded by share of the layer maximum unless the layer sets its own colours.',
    domains: ALL_ATTACK, sources: ['library-layers', 'workspace-local'],
    zeroMeaning: 'The technique is not in the active layer. Not known to us, not safe.',
    ramp: relative('#12122a', ['#1e3a5f', '#2f6ab0', '#38bdf8', '#a78bfa'], 'not in layer') },
  { value: 'frequency', label: 'Frequency', short: 'Frequency', group: 'Coverage & Posture',
    question: 'How many ATT&CK groups are recorded using this technique?',
    rung: 'Threat',
    formula: 'Count of group (intrusion-set) uses of the technique in the loaded bundle.',
    domains: ALL_ATTACK, sources: ['attack-bundle'],
    zeroMeaning: 'No group use is recorded in this release. Not known to us, not safe.',
    ramp: relative('#1c2a38', ['#1e3a5f', '#1565c0', '#0ea5e9', '#38bdf8']) },

  // Threat Landscape
  { value: 'risk', label: 'Threat-weighted mapping gap', short: 'Threat-weighted gap', group: 'Threat Landscape',
    question: 'Where is recorded adversary use high and mapped mitigation thin?',
    rung: 'Threat',
    formula: 'Groups using the technique x (1 + 1 / (mapped mitigations + 1)).',
    domains: ALL_ATTACK, sources: ['attack-bundle'],
    zeroMeaning: 'No group use is recorded, so there is no score. Not known to us, not safe.',
    ramp: relative('#eceff1', ['#ff7043', '#e53935', '#b71c1c', '#4a0000']) },
  { value: 'exposure', label: 'Selected adversaries', short: 'Selected adversaries', group: 'Threat Landscape',
    question: 'How many of the adversary groups you selected use this technique?',
    rung: 'Threat',
    formula: 'Count of the groups in the active threat filter recorded using the technique; empty until groups are selected.',
    domains: ALL_ATTACK, sources: ['attack-bundle'],
    zeroMeaning: 'None of the selected groups is recorded using it, or no group is selected. Not known to us, not safe.',
    ramp: relative('#eceff1', ['#ffb74d', '#ff7043', '#e53935', '#b71c1c']) },
  { value: 'software', label: 'Software', short: 'Software', group: 'Threat Landscape',
    question: 'How many malware and tool families are recorded using this technique?',
    rung: 'Threat',
    formula: 'Count of software (malware and tool) uses of the technique in the loaded bundle.',
    domains: ALL_ATTACK, sources: ['attack-bundle'],
    zeroMeaning: 'No software use is recorded in this release. Not known to us, not safe.',
    ramp: relative('#eceff1', ['#ffb74d', '#ff7043', '#e53935', '#b71c1c']) },
  { value: 'campaign', label: 'Campaign', short: 'Campaign', group: 'Threat Landscape',
    question: 'How many campaigns are recorded using this technique?',
    rung: 'Threat',
    formula: 'Count of campaign uses of the technique in the loaded bundle.',
    domains: ALL_ATTACK, sources: ['attack-bundle'],
    zeroMeaning: 'No campaign use is recorded in this release. Not known to us, not safe.',
    ramp: relative('#eceff1', ['#ce93d8', '#ab47bc', '#7b1fa2', '#4a148c']) },
  { value: 'intelligence', label: 'Intelligence', short: 'Intelligence', group: 'Threat Landscape',
    question: 'How much threat intelligence links to this technique?',
    rung: 'Threat',
    formula: 'Groups recorded using the technique, plus 1 when the MISP galaxy has an attack-pattern cluster for it.',
    domains: ALL_ATTACK, sources: ['attack-bundle', 'misp-galaxy'],
    zeroMeaning: 'No group use and no MISP cluster is recorded. Not known to us, not safe.',
    ramp: relative('#0a1a2e', ['#1a3a7a', '#5a2d8b', '#8b1a5a', '#d32f2f']) },
  { value: 'my-exposure', label: 'My Exposure', short: 'My Exposure', group: 'Threat Landscape',
    question: 'How many of your assets map to this technique?',
    rung: 'Exposure',
    formula: 'For each asset in your inventory, its software keywords are matched to techniques through a hand-picked table and the CVE-to-technique mappings; the score is the number of matching assets.',
    domains: ENTERPRISE, sources: ['workspace-local', 'project-authored', 'ctid-attack-to-cve'],
    zeroMeaning: 'No asset in your inventory maps here, or the inventory is empty. Not known to us, not safe.',
    ramp: relative('#1a2332', ['#ff9800', '#f44336', '#d32f2f', '#b71c1c']) },

  // Vulnerabilities
  { value: 'kev', label: 'KEV', short: 'KEV', group: 'Vulnerabilities',
    question: 'How many CISA KEV CVEs link to this technique?',
    rung: 'Threat',
    formula: 'Distinct KEV CVEs linked to the technique through their CWE exploitation anchors or the CTID KEV mapping.',
    domains: ENTERPRISE, sources: ['cisa-kev', 'cwe-exploitation-anchor', 'ctid-kev'],
    zeroMeaning: 'No KEV CVE is linked, or the KEV catalogue did not load. Not known to us, not safe.',
    ramp: relative('#eceff1', ['#ffd54f', '#ffb300', '#ff7043', '#d32f2f']) },
  { value: 'cve', label: 'CVE', short: 'CVE', group: 'Vulnerabilities',
    question: 'How many CVEs does CTID map to this technique?',
    rung: 'Threat',
    formula: 'Count of CVEs mapped to the technique, or to its sub-techniques, in CTID attack_to_cve and the CTID KEV mapping.',
    domains: ENTERPRISE, sources: ['ctid-attack-to-cve', 'ctid-kev'],
    zeroMeaning: 'No CVE is mapped here. Not known to us, not safe.',
    ramp: relative('#1a2332', ['#4a1a4a', '#7b2d8b', '#a855b5', '#d946ef']) },
  { value: 'epss', label: 'EPSS Prob.', short: 'EPSS', group: 'Vulnerabilities',
    question: 'How likely, on average, are the CVEs mapped to this technique to be exploited soon?',
    rung: 'Threat',
    formula: 'Mean FIRST EPSS probability over the CVEs mapped to the technique that have a score.',
    domains: ENTERPRISE, sources: ['epss', 'ctid-attack-to-cve', 'ctid-kev'],
    zeroMeaning: 'No mapped CVE has an EPSS score, or EPSS did not load. Not known to us, not safe.',
    ramp: stops('threshold', [['#1a1a0a', 'none'], ['#5c4a00', '<1%'], ['#c17900', '1-5%'], ['#e65100', '5-20%'], ['#d32f2f', '20%+']]) },
  { value: 'kill-chain', label: 'CVE Kill Chain', short: 'Kill Chain', group: 'Vulnerabilities',
    question: 'How many CVE-to-CWE-to-CAPEC chains reach this technique?',
    rung: 'Threat',
    formula: 'Count of CVE2CAPEC chains that end at the technique.',
    domains: ENTERPRISE, sources: ['cve2capec'],
    zeroMeaning: 'No chain reaches this technique, or CVE2CAPEC did not load. Not known to us, not safe.',
    ramp: relative('#0e0a1a', ['#2d1a5e', '#5a2d8b', '#7b3faa', '#9c5cc5']) },
  { value: 'poc-exploits', label: 'PoC Exploits', short: 'PoC', group: 'Vulnerabilities',
    question: 'How many CVEs with a public proof-of-concept map to this technique?',
    rung: 'Threat',
    formula: 'Distinct CVEs listed in the trickest PoC index whose CTID mapping includes the technique or its sub-techniques.',
    domains: ENTERPRISE, sources: ['trickest-poc', 'ctid-attack-to-cve', 'ctid-kev'],
    zeroMeaning: 'No mapped CVE has a listed PoC, or the index did not load. Not known to us, not safe.',
    ramp: relative('#1a0e0a', ['#5c2a0a', '#a84a1a', '#d96a2a', '#ff8c3a']) },

  // Detections
  { value: 'detection', label: 'Detection content available', short: 'Detection content', group: 'Detections',
    question: 'How much detection and test content is available for this technique?',
    rung: 'Known',
    formula: 'Sigma rules x 3 + D3FEND countermeasures x 2 + CAR analytics x 2 + Atomic tests x 1.',
    domains: ENTERPRISE, sources: ['sigmahq', 'd3fend-seed', 'car-seed', 'atomic'],
    zeroMeaning: 'No detection or test content is available here. Not known to us, not safe.',
    ramp: relative('#1a2332', ['#0c2d2d', '#0d5e5e', '#0e8a7a', '#10b981']) },
  { value: 'sigma', label: 'Sigma Rules', short: 'Sigma', group: 'Detections',
    question: 'How many SigmaHQ rules are tagged with this technique?',
    rung: 'Known',
    formula: 'Rule count for the technique in the SigmaHQ ATT&CK coverage layer.',
    domains: ENTERPRISE, sources: ['sigmahq'],
    zeroMeaning: 'No SigmaHQ rule is tagged, or the coverage layer did not load. Not known to us, not safe.',
    ramp: relative('#0a1a1a', ['#0d4a3a', '#0d7a5e', '#0ea87a', '#10b981']) },
  { value: 'elastic', label: 'Elastic Rules', short: 'Elastic', group: 'Detections',
    question: 'How many Elastic detection rules reference this technique?',
    rung: 'Known',
    formula: 'Rules in elastic/detection-rules whose threat mapping names the technique or one of its sub-techniques, read from the rule bodies at a pinned commit and bundled as a snapshot that the monthly data refresh rebuilds.',
    domains: ENTERPRISE, sources: ['elastic'],
    zeroMeaning: 'No rule names this technique at the pinned commit, or the bundled rule snapshot did not load (the banner says why). Not known to us, not safe.',
    ramp: relative('#0a1a0a', ['#1a3a1a', '#2a6a2a', '#3a9a3a', '#4caf50']) },
  { value: 'splunk', label: 'Splunk Detections', short: 'Splunk', group: 'Detections',
    question: 'How many Splunk security_content detections reference this technique?',
    rung: 'Known',
    formula: 'Detections in splunk/security_content whose mitre_attack_id list names the technique or one of its sub-techniques, read from the detection bodies at a pinned commit and bundled as a snapshot that the monthly data refresh rebuilds.',
    domains: ENTERPRISE, sources: ['splunk'],
    zeroMeaning: 'No detection names this technique at the pinned commit, or the bundled rule snapshot did not load (the banner says why). Not known to us, not safe.',
    ramp: relative('#1a0a0a', ['#4a2a0a', '#7a4a1a', '#c06a20', '#ff9800']) },
  { value: 'wazuh', label: 'Wazuh stock rules (curated)', short: 'Wazuh stock rules', group: 'Detections',
    question: 'How many Wazuh stock rules carry this technique?',
    rung: 'Known',
    formula: 'Count of rules for the technique in the curated in-code Wazuh stock-rule table.',
    domains: ENTERPRISE, sources: ['wazuh-stock-rules'],
    zeroMeaning: 'No stock rule in the curated table carries it. Not known to us, not safe.',
    ramp: relative('#0a1520', ['#0d3a5c', '#1a6fa0', '#2196c8', '#3aabe0']) },
  { value: 'm365', label: 'M365 Defender', short: 'M365', group: 'Detections',
    question: 'How many Microsoft 365 Defender hunting queries reference this technique?',
    rung: 'Known',
    formula: 'Count of hunting-query files matched to the technique in the archived Microsoft-365-Defender-Hunting-Queries tree.',
    domains: ENTERPRISE, sources: ['m365-hunting'],
    zeroMeaning: 'No hunting query matches, or the tree did not load. Not known to us, not safe.',
    ramp: relative('#0a1a2e', ['#003a6e', '#005a9e', '#0078d4', '#4ca6ff']) },
  { value: 'car', label: 'CAR', short: 'CAR', group: 'Detections',
    question: 'How many MITRE CAR analytics cover this technique?',
    rung: 'Known',
    formula: 'The larger of the MITRE CAR ATT&CK layer count (sub-techniques rolled up) and the in-code CAR seed count.',
    domains: ENTERPRISE, sources: ['car', 'car-seed'],
    zeroMeaning: 'No CAR analytic is mapped, or the layer did not load. Not known to us, not safe.',
    ramp: relative('#0a0a1a', ['#0d2a4a', '#1a4a7a', '#2a6aaa', '#58a6ff']) },
  { value: 'atomic', label: 'Atomic', short: 'Atomic', group: 'Detections',
    question: 'How many Atomic Red Team tests exercise this technique?',
    rung: 'Known',
    formula: 'Test count for the technique in the Atomic Red Team ATT&CK layer.',
    domains: ENTERPRISE, sources: ['atomic'],
    zeroMeaning: 'No Atomic test is listed, or the layer did not load. Not known to us, not safe.',
    ramp: relative('#1a1a0a', ['#6d3a10', '#c06020', '#e08030', '#f0a040']) },

  // Frameworks
  { value: 'd3fend', label: 'D3FEND', short: 'D3FEND', group: 'Frameworks',
    question: 'How many D3FEND countermeasures are mapped to this technique?',
    rung: 'Known',
    formula: 'Countermeasure count for the technique in the in-code D3FEND seed; replaced per technique by the live D3FEND API answer once it has been fetched.',
    domains: ENTERPRISE, sources: ['d3fend-seed'],
    zeroMeaning: 'No countermeasure is in the seed for it. Not known to us, not safe.',
    ramp: relative('#d32f2f', ['#e64a19', '#f57c00', '#1565c0', '#1a6fba']) },
  { value: 'engage', label: 'Engage', short: 'Engage', group: 'Frameworks',
    question: 'How many MITRE Engage activities address this technique?',
    rung: 'Known',
    formula: 'Count of Engage activities mapped to the technique.',
    domains: ENTERPRISE, sources: ['engage'],
    zeroMeaning: 'No Engage activity is mapped, or Engage did not load. Not known to us, not safe.',
    ramp: relative('#0a1a0a', ['#4a3a10', '#906020', '#c08030', '#f0a040']) },
  { value: 'nist', label: 'NIST 800-53', short: 'NIST', group: 'Frameworks',
    question: 'How many NIST 800-53 rev5 controls does CTID map to this technique?',
    rung: 'Known',
    formula: 'Count of NIST 800-53 rev5 controls mapped to the technique in the CTID mapping.',
    domains: ENTERPRISE, sources: ['ctid-nist-800-53'],
    zeroMeaning: 'No control is mapped, or the mapping did not load. Not known to us, not safe.',
    ramp: relative('#0d1b2a', ['#1a4a7a', '#1565c0', '#1976d2', '#42a5f5']) },
  { value: 'veris', label: 'VERIS Actions', short: 'VERIS', group: 'Frameworks',
    question: 'How many VERIS actions does CTID map to this technique?',
    rung: 'Known',
    formula: 'Count of VERIS actions mapped to the technique in the CTID mapping.',
    domains: ENTERPRISE, sources: ['ctid-veris'],
    zeroMeaning: 'No VERIS action is mapped, or the mapping did not load. Not known to us, not safe.',
    ramp: relative('#1a0a0a', ['#5c1a1a', '#a83232', '#d64e4e', '#f28b8b']) },
  { value: 'cri', label: 'CRI Profile', short: 'CRI', group: 'Frameworks',
    question: 'How many CRI Profile controls does CTID map to this technique?',
    rung: 'Known',
    formula: 'Count of CRI Profile controls mapped to the technique in the CTID mapping.',
    domains: ENTERPRISE, sources: ['ctid-cri'],
    zeroMeaning: 'No CRI control is mapped, or the mapping did not load. Not known to us, not safe.',
    ramp: relative('#1a0a2e', ['#ce93d8', '#ab47bc', '#8e24aa', '#6a1b9a']) },
  { value: 'csa-ccm', label: 'CSA CCM', short: 'CSA CCM', group: 'Frameworks',
    question: 'How many CSA CCM controls does CTID map to this technique?',
    rung: 'Known',
    formula: 'Count of CSA Cloud Controls Matrix controls mapped to the technique in the CTID mapping.',
    domains: ENTERPRISE, sources: ['ctid-csa-ccm'],
    zeroMeaning: 'No CCM control is mapped, or the mapping did not load. Not known to us, not safe.',
    ramp: relative('#0a1a10', ['#1a4a2a', '#2a7a3a', '#3aaa4a', '#4cce5a']) },
  { value: 'm365-controls', label: 'M365 Controls', short: 'M365 Ctl', group: 'Frameworks',
    question: 'How many Microsoft 365 security capabilities does CTID map to this technique?',
    rung: 'Known',
    formula: 'Count of Microsoft 365 capabilities mapped to the technique in the CTID mapping.',
    domains: ENTERPRISE, sources: ['ctid-m365'],
    zeroMeaning: 'No capability is mapped, or the mapping did not load. Not known to us, not safe.',
    ramp: relative('#0a1028', ['#0a3068', '#0050a8', '#0070e8', '#40a0ff']) },
  { value: 'f3-origin', label: 'F3 Origin', short: 'F3 Origin', group: 'Frameworks',
    question: 'Is this F3 technique shared with ATT&CK or native to fraud?',
    rung: 'Known',
    formula: 'T-prefixed ids are shared with ATT&CK, F-prefixed ids are fraud-native; the prefix is the CTID isAttack flag.',
    domains: ['f3'], sources: ['attack-bundle'],
    domainNote: 'it sorts CTID F3 fraud-framework ids by their T or F prefix, so it exists for CTID F3 only',
    zeroMeaning: 'No zero state: every F3 technique is either shared or fraud-native.',
    ramp: stops('categorical', [['#1565c0', 'shared w/ ATT&CK'], ['#6a1b9a', 'fraud-native']]) },

  // Registry-hosted lenses (P2-13). Appended last so every older entry keeps
  // its index; the cell, minimap and legend colour them through `color`.
  { value: 'posture', label: lensLabel('posture'), short: 'Posture', group: 'Coverage & Posture',
    question: 'What is covered (self-attested or range), and what has a recorded detection?',
    rung: 'Mixed',
    formula: `Each technique shows its own rung from the data you recorded: a recorded detection (faded once older than its window), else Covered (self-attested or range) from implemented mitigations, declared controls, confirmations and range marks (partial when ${PARTIAL_CAUSES_FORMULA}), else Known: mapped when reference data exists.`,
    domains: ALL_DOMAINS, sources: ['attack-bundle', 'workspace-local'],
    zeroMeaning: 'No reference data is mapped and nothing of yours is recorded. Not known to us, not safe.',
    ramp: { scale: 'categorical', stops: postureRampStops() },
    project: postureProject, color: postureColor },

  // P2-14 (E2.2-b), appended after Posture so every older entry keeps its index.
  { value: 'proven', label: lensLabel('proven'),
    short: 'Proven', // truth-vocab-allow proven-only -- the Proven lens short label; gen-facts reads it as a literal; the lens shows Proven-rung data only
    group: 'Coverage & Posture',
    question: 'Where has a named detection fired or blocked on a recorded date?',
    rung: 'Proven',
    formula: 'From the validation runs you recorded or imported: 3 when a named detection fired or blocked in production within its window, 2 when it did so in the range or in your own run, 1 when the newest such record is older than its window (range 90, production 180, own run 90 days), 0 otherwise. A check mark shows on every scored cell, and a lab badge when the best record is from the range.',
    domains: ALL_DOMAINS, sources: ['attack-bundle', 'workspace-local'],
    zeroMeaning: 'No named detection is recorded for this technique. Not known to us, not safe.',
    ramp: { scale: 'categorical', stops: rampStopsOf(provenLegendStops) },
    project: provenProject, color: provenColor, legend: provenLegendStops },
  { value: 'covered', label: lensLabel('covered'), short: 'Covered (self-attested or range)', group: 'Coverage & Posture',
    question: 'What have you declared or deployed for this technique, by your own statement or in the range?',
    rung: 'Covered', qualifier: 'self-attested',
    formula: `From implemented mitigations, declared controls, confirmations, configured telemetry and range marks: 2 when one reaches the technique in full, 1 when ${PARTIAL_CAUSES_FORMULA} (partial, drawn dashed), 0 otherwise. A later failed run removes the full marks it contradicts.`,
    domains: ALL_DOMAINS, sources: ['attack-bundle', 'workspace-local'],
    zeroMeaning: 'Nothing of yours reaches this technique. Not known to us, not safe.',
    ramp: { scale: 'categorical', stops: rampStopsOf(coveredLegendStops) },
    project: coveredProject, color: coveredColor, legend: coveredLegendStops },

  // Live Defense (first vertical slice of the sourced-matrix vision). Appended at the
  // very end: this keeps every earlier entry's index (the pre-registry frozen slice
  // HEATMAP_MODES.slice(0, 33) and the registry block posture/proven/covered at 33/34/35
  // are unchanged). It is grouped under Vulnerabilities by its `group`, not its position.
  // Legacy-switchboard (no project/color): the matrix scores it from LiveDefenseService,
  // which reads the gated, pinned live-defense.layer.json. A Threat-dimension lens, not a
  // posture rung; new and under review, so it is not in the frozen snapshot baseline.
  { value: 'live-defense', label: 'Live Defense', short: 'Live Defense', group: 'Vulnerabilities',
    question: 'Which techniques do the KEV-listed CVEs map to, weighted by recency?',
    rung: 'Threat',
    formula: 'Recency-weighted KEV exploitation pressure: each CVE in the pinned CISA KEV snapshot is mapped to a technique by its CWE exploitation anchor, then weighted by a 180-day recency half-life and known ransomware use, and scaled against the highest technique. A dated, sourced artifact (live-defense.layer.json), gated and committed offline; the brief and the KEV CVEs behind each cell are in live-defense.evidence.json. Limitation: the mapping is by CWE exploitation class, so only five techniques can heat (T1190, T1059, T1078, T1133, T1068) and a weakness class can place a locally-exploited CVE under a network technique (e.g. a privilege-escalation flaw counts toward T1190). It reads KEV exploitation pressure as of the pinned snapshot, never your posture.',
    domains: ENTERPRISE, sources: ['cisa-kev-snapshot', 'cwe-exploitation-anchor'],
    zeroMeaning: 'No KEV CVE anchors this technique, or the artifact did not load. Not known to us, not safe.',
    ramp: relative('#12122a', ['#5a1a1a', '#9a2a1a', '#d4551b', '#ff7a18']) },
] as const;

export const HEATMAP_GROUPS = ['Threat Landscape', 'Vulnerabilities', 'Detections', 'Frameworks', 'Coverage & Posture'] as const;

export function heatmapModeDef(mode: HeatmapMode): HeatmapModeDef | undefined {
  return HEATMAP_MODES.find(m => m.value === mode);
}

export function heatmapShortLabel(mode: HeatmapMode): string {
  return heatmapModeDef(mode)?.short ?? mode;
}

export function nextHeatmapMode(mode: HeatmapMode): HeatmapMode {
  const values = HEATMAP_MODES.map(m => m.value);
  return values[(values.indexOf(mode) + 1) % values.length];
}

/** The legend's rung badge text (4.7): KNOWN, COVERED self-attested, THREAT, EXPOSURE. */
export function lensRungBadge(def: Pick<HeatmapModeDef, 'rung' | 'qualifier'>): string {
  const rung = def.rung.toUpperCase();
  return def.qualifier ? `${rung} ${def.qualifier}` : rung;
}

/** Whether a lens has data for an ATT&CK domain, and if not, why (E1.2). */
export interface LensAvailability {
  readonly available: boolean;
  /** Short tag for a disabled control, e.g. 'n/a for ICS ATT&CK'; null when available. */
  readonly short: string | null;
  /** The full stated reason; null when available. */
  readonly reason: string | null;
}

const AVAILABLE: LensAvailability = { available: true, short: null, reason: null };

/**
 * Base colour of a cell whose lens has no data in the domain on screen. A
 * neutral grey that is in no lens ramp; the cell adds the diagonal hatch on
 * top (4.1 'n/a in this domain': diagonal hatch, never a ramp colour).
 */
export const LENS_NA_COLOR = '#9e9e9e';

/**
 * A lens is available in a domain exactly when that domain is in its
 * domains[] (the domains its sources actually cover). An unavailable lens is
 * disabled in the lens picker and rendered as 'n/a in this domain' (hatched,
 * never a ramp colour) instead of an all-zero map, so a missing source never
 * reads as a zero.
 */
export function lensAvailability(def: Pick<HeatmapModeDef, 'label' | 'domains' | 'sources' | 'domainNote'>, domain: AttackDomain): LensAvailability {
  if (def.domains.includes(domain)) return AVAILABLE;
  const short = `n/a for ${domainLabel(domain)}`;
  const why = def.domainNote
    ?? `its sources (${[...new Set(def.sources.map((id) => LENS_SOURCES[id].name))].join(', ')}) have data for ${def.domains.map(domainLabel).join(' and ')} only`;
  return { available: false, short, reason: `${def.label} is ${short}: ${why}.` };
}

/**
 * The ATT&CK matrix domains (Enterprise, ICS, Mobile). The CTID F3 Fraud
 * Framework (`f3`) is a separate framework, not an ATT&CK matrix.
 */
export const ATTACK_MATRIX_DOMAINS: readonly AttackDomain[] = ['enterprise', 'ics', 'mobile'];

/**
 * Whether a lens belongs in `domain`'s picker at all (E1.2 vs cross-framework).
 * A lens for the same framework family as the domain is listed — enabled when it
 * has data, else shown disabled with a reason. A lens from the *other* framework
 * family (an F3-fraud lens in an ATT&CK picker, or an ATT&CK lens in the F3
 * picker) is dropped entirely rather than shown as permanently-disabled noise.
 */
export function lensInDomainFamily(def: Pick<HeatmapModeDef, 'domains'>, domain: AttackDomain): boolean {
  if (def.domains.includes(domain)) return true;
  const domainIsAttack = ATTACK_MATRIX_DOMAINS.includes(domain);
  const modeIsAttack = def.domains.some((d) => ATTACK_MATRIX_DOMAINS.includes(d));
  return domainIsAttack === modeIsAttack;
}

/** True when the lens for `mode` has data in `domain` (unknown modes count as available). */
export function isLensAvailable(mode: HeatmapMode, domain: AttackDomain): boolean {
  const def = heatmapModeDef(mode);
  return !def || lensAvailability(def, domain).available;
}

/** Every lens that has no data in `domain`, in registry order. */
export function unavailableLenses(domain: AttackDomain): HeatmapModeDef[] {
  return HEATMAP_MODES.filter((m) => !lensAvailability(m, domain).available);
}

/** What each rung or dimension means (plan 4.1), as the definition card states it. */
export const LENS_RUNG_MEANING: Readonly<Record<LensRung, string>> = {
  Known: 'Reference data: the world knows how to mitigate, detect or test this. It makes no claim about your environment.',
  Covered: 'Something you declared is deployed for this, but it has not been shown to fire.',
  Proven: 'A named detection fired, or the technique was blocked, on a recorded date.',
  Threat: 'How much adversaries care about this. A threat dimension, never a posture rung.',
  Exposure: 'Whether this is reachable in your estate. An exposure dimension, never a posture rung.',
  Mixed: 'Each cell shows its own rung: Known, Covered (self-attested or range) or a recorded detection.',
};
