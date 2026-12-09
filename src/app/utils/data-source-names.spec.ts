// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Plan P1 row E1.6: "data-source ids are normalised case-insensitively
// (macOS:unifiedlog vs macos:unifiedlog)"; acceptance "the data-source filter
// lists each component once". The rendered filter is checked in
// matrix-controls.component.spec.ts; these cases pin the rule and run it over
// the bundled ATT&CK releases with the production parser.
import { HttpClient } from '@angular/common/http';
import { DataService } from '../services/data.service';
import { Domain } from '../models/domain';
import {
  canonicalDataSourceSpellings,
  dataSourceKey,
  distinctDataSourceNames,
  sameDataSource,
} from './data-source-names';

describe('data-source names (E1.6)', () => {
  it('compares names case-insensitively, ignoring surrounding space', () => {
    expect(dataSourceKey(' macOS:unifiedlog ')).toBe('macos:unifiedlog');
    expect(sameDataSource('macOS:unifiedlog', 'macos:unifiedlog')).toBeTrue();
    expect(sameDataSource('NSM:Flow', 'NSM:FLow')).toBeTrue();
    expect(sameDataSource('NSM:Flow', 'NSM:Firewall')).toBeFalse();
    expect(sameDataSource(null, 'x')).toBeFalse();
  });

  it('keeps the spelling used most often, whatever the order of the input', () => {
    const names = ['macOS:unifiedlog', 'macos:unifiedlog', 'macos:unifiedlog', 'WinEventLog:Sysmon'];
    for (const order of [names, [...names].reverse()]) {
      const canonical = canonicalDataSourceSpellings(order);
      expect(canonical.get('macos:unifiedlog')).toBe('macos:unifiedlog');
      expect(canonical.get('wineventlog:sysmon')).toBe('WinEventLog:Sysmon');
      expect(canonical.size).toBe(2);
    }
  });

  it('breaks a tie by ordinal order, so the choice is deterministic', () => {
    expect(canonicalDataSourceSpellings(['EDR:telemetry', 'EDR:Telemetry']).get('edr:telemetry')).toBe('EDR:Telemetry');
    expect(canonicalDataSourceSpellings(['EDR:Telemetry', 'EDR:telemetry']).get('edr:telemetry')).toBe('EDR:Telemetry');
  });

  it('lists each source once, empty names dropped', () => {
    expect(distinctDataSourceNames(['macOS:unifiedlog', '', 'macos:unifiedlog', 'macos:unifiedlog', 'File']))
      .toEqual(['File', 'macos:unifiedlog']);
  });

  describe('over the bundled ATT&CK releases (production parser)', () => {
    const domains: Record<string, Domain> = {};
    const rawLogSourceNames: Record<string, string[]> = {};

    beforeAll(async () => {
      const parser = new DataService(null as unknown as HttpClient) as unknown as {
        parseBundle(bundle: unknown, name?: string): Domain;
      };
      for (const d of ['enterprise', 'ics', 'mobile']) {
        const bundle = await fetch(`/assets/data/${d}-attack.json`).then(r => r.json());
        domains[d] = parser.parseBundle(bundle, d);
        rawLogSourceNames[d] = (bundle.objects as Array<{ type: string; x_mitre_log_sources?: Array<{ name?: unknown }> }>)
          .filter(o => o.type === 'x-mitre-data-component')
          .flatMap(o => (o.x_mitre_log_sources ?? []).map(ls => ls?.name))
          .filter((n): n is string => typeof n === 'string');
      }
    }, 120000);

    // ATT&CK's v18+ log-source model names a data component's source by its first
    // log source (x_mitre_log_sources[0].name). The deprecated x-mitre-data-source
    // objects still ship (38 enterprise / 17 ics / 6 mobile in 20.1, all deprecated),
    // but the parser no longer reads them for the name. The bundle spells some log
    // sources inconsistently — a trailing space ('saas:audit ') or case ('NSM:FLow'
    // vs 'NSM:Flow', 'macOS:unifiedlog' vs 'macos:unifiedlog') — so the parser
    // canonicalises them (data.service.ts, "One spelling per data source"). v20.1 also
    // reordered many components' log sources, so the first-source NAME shifts for ~20
    // enterprise components (e.g. File Access macos:unifiedlog -> android:logcat); that
    // reordering, not a model change, is why the earlier first-source fixtures were
    // replaced. These cases run the canonicaliser over the real releases, and each
    // fails if the canonicaliser is disabled.

    // Surrounding-space case: "User Account Authentication"'s first log source is
    // 'saas:audit ' (one trailing space) in all three 20.1 bundles; the parser trims
    // it. Disable the canonicaliser and this reads 'saas:audit ' instead.
    for (const d of ['enterprise', 'ics', 'mobile']) {
      it(`${d}: a trailing-space source name is trimmed to its canonical spelling`, () => {
        const uaa = domains[d].dataComponents.find(dc => dc.name === 'User Account Authentication');
        expect(uaa).withContext(`${d} has a User Account Authentication component`).toBeTruthy();
        expect(uaa!.dataSourceName).toBe('saas:audit');
      });
    }

    // Case-insensitive case: the enterprise bundle carries both 'NSM:Flow'/'NSM:FLow'
    // and 'macos:unifiedlog'/'macOS:unifiedlog' among its log sources; the distinct
    // list the data-source filter is built from keeps one spelling each. Disable the
    // canonicaliser and both spellings survive.
    it('enterprise: case-variant log sources collapse to one spelling', () => {
      const distinct = distinctDataSourceNames(rawLogSourceNames['enterprise']);
      expect(distinct).toContain('NSM:Flow');
      expect(distinct).not.toContain('NSM:FLow');
      expect(distinct).toContain('macos:unifiedlog');
      expect(distinct).not.toContain('macOS:unifiedlog');
    });

    // Parser path (not only the helper): Driver Metadata's first log source is
    // 'macos:unifiedlog' in 20.1, so the parsed Enterprise data-component names
    // carry that spelling and never the 'macOS:unifiedlog' variant.
    it('enterprise: parsed data-component names use the canonical macos:unifiedlog spelling', () => {
      const parsed = domains['enterprise'].dataComponents.map(dc => dc.dataSourceName);
      expect(parsed).toContain('macos:unifiedlog');
      expect(parsed).not.toContain('macOS:unifiedlog');
    });

    // Invariant: across every component's (already canonical) source name, no single
    // source is left spelled two ways.
    for (const d of ['enterprise', 'ics', 'mobile']) {
      it(`${d}: every data-source name is canonical (no source spelled two ways)`, () => {
        const names = domains[d].dataComponents.map(dc => dc.dataSourceName).filter(Boolean);
        expect(names.length).withContext(`${d} produced data-source names`).toBeGreaterThan(0);
        const spellings = new Map<string, Set<string>>();
        for (const n of names) {
          if (!spellings.has(dataSourceKey(n))) spellings.set(dataSourceKey(n), new Set());
          spellings.get(dataSourceKey(n))!.add(n);
        }
        const split = [...spellings.values()].filter(s => s.size > 1).map(s => [...s]);
        expect(split).withContext('sources with more than one spelling').toEqual([]);
      });
    }
  });
});
