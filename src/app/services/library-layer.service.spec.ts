// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { TestBed } from '@angular/core/testing';
import { provideHttpClient, withXhr } from '@angular/common/http';
import { HttpTestingController, provideHttpClientTesting } from '@angular/common/http/testing';
import {
  LIBRARY_LAYER_GROUPS, LibraryLayerMeta, LibraryLayerService, UNGROUPED_LIBRARY_LAYERS, groupLibraryLayers,
  foldDemoLibraryGroups, DEMO_LIBRARY_GROUP,
} from './library-layer.service';
import { SourceRegistryService } from './source-registry.service';

describe('LibraryLayerService', () => {
  let service: LibraryLayerService;
  let httpMock: HttpTestingController;

  const MANIFEST = [
    { file: 'web-application-attacks.json', name: 'TeamStarWolf - Web Application Attacks', description: 'curated' },
    { file: 'cloud-attacks.json', name: 'TeamStarWolf - Cloud Attacks', description: 'curated' },
  ];

  beforeEach(() => {
    TestBed.configureTestingModule({
      providers: [provideHttpClient(withXhr()), provideHttpClientTesting()],
    });
    service = TestBed.inject(LibraryLayerService);
    httpMock = TestBed.inject(HttpTestingController);
  });

  afterEach(() => httpMock.verify());

  function flushManifest(data: unknown = MANIFEST): void {
    httpMock.expectOne('assets/data/library-layers/index.json').flush(data as object);
  }

  it('loads the manifest on construction', () => {
    flushManifest();
    expect(service.manifest.length).toBe(2);
    expect(service.manifest[0].file).toBe('web-application-attacks.json');
  });

  it('is resilient to a missing/failed manifest', () => {
    httpMock.expectOne('assets/data/library-layers/index.json').error(new ProgressEvent('error'));
    expect(service.manifest).toEqual([]);
  });

  it('loads a layer, exposes its scores, and tracks the active file', () => {
    flushManifest();
    service.setActive('web-application-attacks.json');
    expect(service.activeFile).toBe('web-application-attacks.json');
    httpMock.expectOne('assets/data/library-layers/web-application-attacks.json').flush({
      name: 'TeamStarWolf - Web Application Attacks',
      description: 'curated',
      techniques: [
        { techniqueID: 'T1190', tactic: 'initial-access', score: 100 },
        { techniqueID: 'T1059.007', tactic: 'execution', score: 80 },
      ],
    });
    expect(service.getScore('T1190')).toBe(100);
    expect(service.getScore('T1059.007')).toBe(80);
    expect(service.getScore('T9999')).toBe(0);
    expect(service.maxScore()).toBe(100);
    expect(service.activeMeta()?.name).toContain('Web Application Attacks');
  });

  it('keeps the scores of the layer selected last when an earlier request resolves later', () => {
    // Pick a large layer, then immediately a small one: the small file resolves
    // first; the large one must not overwrite the active scores when it lands.
    flushManifest();
    let changes = 0;
    service.changed$.subscribe(() => changes++);
    const before = changes;

    service.setActive('web-application-attacks.json');
    service.setActive('cloud-attacks.json');
    httpMock.expectOne('assets/data/library-layers/cloud-attacks.json').flush({
      name: 'y', description: 'y', techniques: [{ techniqueID: 'T1078', score: 90 }],
    });
    expect(service.getScore('T1078')).toBe(90);
    expect(changes).toBe(before + 1);

    httpMock.expectOne('assets/data/library-layers/web-application-attacks.json').flush({
      name: 'x', description: 'x', techniques: [{ techniqueID: 'T1190', score: 50 }],
    });
    expect(service.activeFile).toBe('cloud-attacks.json');
    expect(service.getScore('T1078')).toBe(90);
    expect(service.getScore('T1190')).toBe(0);
    expect(changes).toBe(before + 1); // the stale response did not re-render

    // ...but it did populate the cache, so re-selecting it costs no request.
    service.setActive('web-application-attacks.json');
    httpMock.expectNone('assets/data/library-layers/web-application-attacks.json');
    expect(service.getScore('T1190')).toBe(50);
  });

  describe('ensureActive', () => {
    it('selects the first manifest layer when none is active', () => {
      flushManifest();
      service.ensureActive();
      expect(service.activeFile).toBe('web-application-attacks.json');
      httpMock.expectOne('assets/data/library-layers/web-application-attacks.json').flush({
        name: 'x', description: 'x', techniques: [{ techniqueID: 'T1190', score: 50 }],
      });
      expect(service.getScore('T1190')).toBe(50);
    });

    it('defers to the manifest when it has not arrived yet, then selects on arrival', () => {
      // A heat=library share link is applied before index.json resolves.
      service.ensureActive();
      expect(service.activeFile).toBeNull();
      expect(service.manifestLoaded).toBe(false);

      flushManifest();
      expect(service.manifestLoaded).toBe(true);
      expect(service.activeFile).toBe('web-application-attacks.json');
      httpMock.expectOne('assets/data/library-layers/web-application-attacks.json').flush({
        name: 'x', description: 'x', techniques: [{ techniqueID: 'T1190', score: 50 }],
      });
      expect(service.getScore('T1190')).toBe(50);
    });

    it('keeps an explicit selection made while the manifest was pending', () => {
      service.ensureActive();
      service.setActive('cloud-attacks.json');
      flushManifest();
      expect(service.activeFile).toBe('cloud-attacks.json');
      httpMock.expectOne('assets/data/library-layers/cloud-attacks.json').flush({ name: 'y', description: 'y', techniques: [] });
      httpMock.expectNone('assets/data/library-layers/web-application-attacks.json');
    });

    it('does nothing once a layer is active, and nothing when the manifest is empty', () => {
      flushManifest();
      service.setActive('cloud-attacks.json');
      httpMock.expectOne('assets/data/library-layers/cloud-attacks.json').flush({ name: 'y', description: 'y', techniques: [] });
      service.ensureActive();
      expect(service.activeFile).toBe('cloud-attacks.json');
      httpMock.expectNone('assets/data/library-layers/web-application-attacks.json');
    });

    it('reports a failed manifest as failed, with the reason, not as a loaded empty list (E1.3)', () => {
      let error: string | null = null;
      service.manifestError$.subscribe(e => (error = e));
      httpMock.expectOne('assets/data/library-layers/index.json').error(new ProgressEvent('error'));
      service.ensureActive();
      expect(service.manifestLoaded).toBe(false);
      expect(error).toBeTruthy();
      expect(service.activeFile).toBeNull();
      expect(TestBed.inject(SourceRegistryService).get('library-layers').status).toBe('failed');
    });

    it('reports a manifest that lists nothing as loaded and empty', () => {
      httpMock.expectOne('assets/data/library-layers/index.json').flush([]);
      expect(service.manifestLoaded).toBe(true);
      expect(TestBed.inject(SourceRegistryService).get('library-layers').status).toBe('empty');
    });
  });

  it('caches a layer and does not re-request it on re-select', () => {
    flushManifest();
    service.setActive('web-application-attacks.json');
    httpMock.expectOne('assets/data/library-layers/web-application-attacks.json').flush({
      name: 'x', description: 'x', techniques: [{ techniqueID: 'T1190', score: 50 }],
    });
    service.setActive('cloud-attacks.json');
    httpMock.expectOne('assets/data/library-layers/cloud-attacks.json').flush({
      name: 'y', description: 'y', techniques: [{ techniqueID: 'T1078', score: 90 }],
    });
    // Re-selecting the first layer should NOT trigger a new HTTP call (cached).
    service.setActive('web-application-attacks.json');
    httpMock.expectNone('assets/data/library-layers/web-application-attacks.json');
    expect(service.getScore('T1190')).toBe(50);
  });

  it('keeps the group and source fields of synced manifest entries', () => {
    const synced = {
      file: 'study-log4shell-cve-2021-44228.json', name: 'TeamStarWolf - Log4Shell (CVE-2021-44228) Case Study',
      description: 'study', blurb: 'short', group: 'Case studies',
      source: 'https://library.teamstarwolf.com/navigator/library-layers/log4shell-cve-2021-44228.json',
    };
    flushManifest([{ ...MANIFEST[0], group: 'Curated themes' }, synced]);
    expect(service.manifest[1].group).toBe('Case studies');
    expect(service.manifest[1].source).toBe(synced.source);
    service.setActive(synced.file);
    httpMock.expectOne(`assets/data/library-layers/${synced.file}`).flush({
      name: synced.name, description: 'study', techniques: [{ techniqueID: 'T1190', tactic: 'initial-access', score: 3 }],
    });
    expect(service.activeMeta()?.source).toBe(synced.source);
    expect(service.getScore('T1190')).toBe(3);
  });
});

describe('groupLibraryLayers', () => {
  const layer = (file: string, group?: string): LibraryLayerMeta => ({ file, name: file, description: '', ...(group ? { group } : {}) });

  it('orders the groups bundled first, then synced, as LIBRARY_LAYER_GROUPS lists them', () => {
    const grouped = groupLibraryLayers([
      layer('fraud.json', 'Fraud'),
      layer('study-b.json', 'Case studies'),
      layer('web.json', 'Curated themes'),
      layer('lylat.json', 'Lylat'),
      layer('study-a.json', 'Case studies'),
      layer('group-x.json', 'Threat groups'),
      layer('vendor.json', 'Vendors'),
    ]);
    expect(grouped.map((g) => g.group)).toEqual(['Curated themes', 'Threat groups', 'Lylat', 'Case studies', 'Vendors', 'Fraud']);
    // Manifest order is kept inside a group.
    expect(grouped[3].layers.map((l) => l.file)).toEqual(['study-b.json', 'study-a.json']);
  });

  it('lists the bundled groups before every synced group', () => {
    expect(LIBRARY_LAYER_GROUPS.slice(0, 5)).toEqual(['Curated themes', 'Threat groups', 'HTB frequency', 'Agentic AI', 'Lylat']);
    expect(LIBRARY_LAYER_GROUPS.slice(5)).toEqual(['Case studies', 'Threat actors', 'Vendors', 'Kill-chain stages', 'Computed', 'Analytics', 'AI', 'Fraud']);
  });

  it('puts an unknown group after the known ones and ungrouped entries last', () => {
    const grouped = groupLibraryLayers([
      layer('none.json'),
      layer('new-b.json', 'Brand new'),
      layer('web.json', 'Curated themes'),
      layer('new-a.json', 'Another new'),
      layer('blank.json', '  '),
    ]);
    expect(grouped.map((g) => g.group)).toEqual(['Curated themes', 'Brand new', 'Another new', UNGROUPED_LIBRARY_LAYERS]);
    expect(grouped[3].layers.map((l) => l.file)).toEqual(['none.json', 'blank.json']);
  });

  it('returns no groups for an empty manifest', () => {
    expect(groupLibraryLayers([])).toEqual([]);
  });
});

describe('foldDemoLibraryGroups', () => {
  const g = (group: string, ...files: string[]) => ({
    group,
    layers: files.map((file) => ({ file, name: file, description: '' }) as LibraryLayerMeta),
  });

  it('merges the demo source groups into one "Demo & novelty" group, placed last', () => {
    const folded = foldDemoLibraryGroups([
      g('Curated themes', 'web.json'),
      g('Lylat', 'lylat-1.json', 'lylat-2.json'),
      g('Threat groups', 'apt29.json'),
      g('Agentic AI', 'swarm.json'),
    ]);
    expect(folded.map((x) => x.group)).toEqual(['Curated themes', 'Threat groups', DEMO_LIBRARY_GROUP]);
    expect(folded.at(-1)!.layers.map((l) => l.file)).toEqual(['lylat-1.json', 'lylat-2.json', 'swarm.json']);
  });

  it('leaves a manifest with no demo groups unchanged', () => {
    const groups = [g('Curated themes', 'web.json'), g('Threat groups', 'apt29.json')];
    expect(foldDemoLibraryGroups(groups)).toEqual(groups);
  });
});
