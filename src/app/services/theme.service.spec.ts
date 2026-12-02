// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { TestBed } from '@angular/core/testing';
import {
  THEME_EXPLICIT_KEY,
  THEME_STORAGE_KEY,
  ThemeService,
  paletteOf,
  schemeOf,
} from './theme.service';

/** A controllable stand-in for matchMedia('(prefers-color-scheme: dark)'). */
class FakeDarkQuery {
  private listeners: Array<(e: MediaQueryListEvent) => void> = [];
  constructor(public matches: boolean) {}
  readonly media = '(prefers-color-scheme: dark)';
  addEventListener(_type: string, fn: (e: MediaQueryListEvent) => void): void {
    this.listeners.push(fn);
  }
  removeEventListener(_type: string, fn: (e: MediaQueryListEvent) => void): void {
    this.listeners = this.listeners.filter((l) => l !== fn);
  }
  /** The OS switches scheme. */
  set(dark: boolean): void {
    this.matches = dark;
    for (const l of [...this.listeners]) l({ matches: dark } as MediaQueryListEvent);
  }
  get listenerCount(): number {
    return this.listeners.length;
  }
}

// Release-1 unification: a first-time visitor sees the TeamStarWolf brand
// palette in the OS light/dark scheme; the toolbar flips the scheme; Navi's
// classic palette is an explicit choice from Settings; a stored choice wins.
describe('ThemeService (unification: brand default, two-axis palette × scheme)', () => {
  let service: ThemeService;
  let os: FakeDarkQuery;

  const clearStorage = () => {
    localStorage.removeItem(THEME_STORAGE_KEY);
    localStorage.removeItem(THEME_EXPLICIT_KEY);
  };
  const classes = () => document.body.classList;

  function start(osDark: boolean): void {
    os = new FakeDarkQuery(osDark);
    spyOn(window, 'matchMedia').and.callFake(((q: string) => {
      expect(q).toBe('(prefers-color-scheme: dark)');
      return os as unknown as MediaQueryList;
    }) as typeof window.matchMedia);
    service = TestBed.inject(ThemeService);
    service.init();
  }

  let hadLight: boolean;
  let hadTsw: boolean;
  let hadTswLight: boolean;
  beforeEach(() => {
    hadLight = classes().contains('light-mode');
    hadTsw = classes().contains('teamstarwolf-mode');
    hadTswLight = classes().contains('teamstarwolf-light-mode');
    clearStorage();
    TestBed.configureTestingModule({});
  });

  afterEach(() => {
    clearStorage();
    classes().toggle('light-mode', hadLight);
    classes().toggle('teamstarwolf-mode', hadTsw);
    classes().toggle('teamstarwolf-light-mode', hadTswLight);
  });

  describe('scheme/palette helpers', () => {
    it('maps each theme to its scheme and palette', () => {
      expect(schemeOf('dark')).toBe('dark');
      expect(schemeOf('light')).toBe('light');
      expect(schemeOf('teamstarwolf')).toBe('dark');
      expect(schemeOf('teamstarwolf-light')).toBe('light');
      expect(paletteOf('dark')).toBe('navi');
      expect(paletteOf('light')).toBe('navi');
      expect(paletteOf('teamstarwolf')).toBe('teamstarwolf');
      expect(paletteOf('teamstarwolf-light')).toBe('teamstarwolf');
    });
  });

  describe('with no stored choice (a fresh profile) — the brand palette, OS scheme', () => {
    it('is TeamStarWolf dark when the OS prefers dark', () => {
      start(true);
      expect(service.theme).toBe('teamstarwolf');
      expect(service.isLight).toBeFalse();
      expect(classes().contains('teamstarwolf-mode')).toBeTrue();
      expect(service.followsOs).toBeTrue();
    });

    it('is TeamStarWolf light when the OS prefers light', () => {
      start(false);
      expect(service.theme).toBe('teamstarwolf-light');
      expect(service.isLight).toBeTrue();
      // Brand light carries BOTH classes: light-mode (so components'
      // :host-context(body.light-mode) overrides fire) + the brand skin.
      expect(classes().contains('teamstarwolf-light-mode')).toBeTrue();
      expect(classes().contains('light-mode')).toBeTrue();
      expect(service.followsOs).toBeTrue();
    });

    it('writes nothing to storage, so the default is never mistaken for a choice', () => {
      start(true);
      expect(localStorage.getItem(THEME_STORAGE_KEY)).toBeNull();
      expect(localStorage.getItem(THEME_EXPLICIT_KEY)).toBeNull();
    });

    it('follows a later OS change, flipping the brand scheme', () => {
      start(false);
      os.set(true);
      expect(service.theme).toBe('teamstarwolf');
      expect(service.isLight).toBeFalse();
      os.set(false);
      expect(service.theme).toBe('teamstarwolf-light');
      expect(service.isLight).toBeTrue();
    });

    it("treats a stored 'light' without the marker as the old automatic default, not a choice", () => {
      localStorage.setItem(THEME_STORAGE_KEY, 'light');
      start(true);
      expect(service.theme).toBe('teamstarwolf');
      expect(service.followsOs).toBeTrue();
    });
  });

  describe('an explicit choice wins and is preserved (migration)', () => {
    it("a stored explicit 'light' keeps Navi's classic light over a dark OS", () => {
      localStorage.setItem(THEME_STORAGE_KEY, 'light');
      localStorage.setItem(THEME_EXPLICIT_KEY, '1');
      start(true);
      expect(service.theme).toBe('light');
      expect(service.palette).toBe('navi');
      expect(service.isLight).toBeTrue();
      expect(classes().contains('light-mode')).toBeTrue();
      expect(service.followsOs).toBeFalse();
    });

    it("a legacy stored 'dark' keeps Navi's classic dark over a light OS", () => {
      localStorage.setItem(THEME_STORAGE_KEY, 'dark');
      start(false);
      expect(service.theme).toBe('dark');
      expect(service.palette).toBe('navi');
      expect(service.isLight).toBeFalse();
      expect(classes().contains('light-mode')).toBeFalse();
      expect(classes().contains('teamstarwolf-mode')).toBeFalse();
      expect(service.followsOs).toBeFalse();
    });

    it('a stored explicit teamstarwolf wins over the OS', () => {
      localStorage.setItem(THEME_STORAGE_KEY, 'teamstarwolf');
      localStorage.setItem(THEME_EXPLICIT_KEY, '1');
      start(false);
      expect(service.theme).toBe('teamstarwolf');
      expect(classes().contains('teamstarwolf-mode')).toBeTrue();
      expect(service.followsOs).toBeFalse();
    });

    it('a stored explicit teamstarwolf-light wins over the OS', () => {
      localStorage.setItem(THEME_STORAGE_KEY, 'teamstarwolf-light');
      localStorage.setItem(THEME_EXPLICIT_KEY, '1');
      start(true);
      expect(service.theme).toBe('teamstarwolf-light');
      expect(service.isLight).toBeTrue();
      expect(classes().contains('teamstarwolf-light-mode')).toBeTrue();
      expect(service.followsOs).toBeFalse();
    });

    it('a stored brand value without the marker is not honoured (defensive) and the OS decides', () => {
      localStorage.setItem(THEME_STORAGE_KEY, 'teamstarwolf');
      start(true);
      expect(service.theme).toBe('teamstarwolf'); // the OS-dark default happens to match
      expect(service.followsOs).toBeTrue();
    });

    it('setTheme stores the choice with the marker and stops following the OS', () => {
      start(true);
      service.setTheme('light');
      expect(service.theme).toBe('light');
      expect(localStorage.getItem(THEME_STORAGE_KEY)).toBe('light');
      expect(localStorage.getItem(THEME_EXPLICIT_KEY)).toBe('1');
      expect(service.followsOs).toBeFalse();
      expect(os.listenerCount).toBe(0);
      os.set(true);
      expect(service.theme).toBe('light');
    });
  });

  describe('the toolbar two-state control (toggleScheme)', () => {
    it('flips the brand palette between dark and light', () => {
      start(true); // TeamStarWolf dark
      expect(service.theme).toBe('teamstarwolf');
      service.toggleScheme();
      expect(service.theme).toBe('teamstarwolf-light');
      expect(service.isLight).toBeTrue();
      service.toggleScheme();
      expect(service.theme).toBe('teamstarwolf');
      expect(service.isLight).toBeFalse();
      expect(service.followsOs).toBeFalse();
      expect(localStorage.getItem(THEME_EXPLICIT_KEY)).toBe('1');
    });

    it('flips the classic palette between dark and light', () => {
      localStorage.setItem(THEME_STORAGE_KEY, 'dark');
      start(true);
      expect(service.theme).toBe('dark');
      service.toggleScheme();
      expect(service.theme).toBe('light');
      service.toggleScheme();
      expect(service.theme).toBe('dark');
    });
  });

  describe('the Settings palette picker (setPalette) keeps the scheme', () => {
    it('switches brand ↔ classic at the current light/dark scheme', () => {
      start(false); // TeamStarWolf light
      expect(service.theme).toBe('teamstarwolf-light');
      service.setPalette('navi');
      expect(service.theme).toBe('light'); // still light
      service.setPalette('teamstarwolf');
      expect(service.theme).toBe('teamstarwolf-light');

      service.toggleScheme(); // to brand dark
      expect(service.theme).toBe('teamstarwolf');
      service.setPalette('navi');
      expect(service.theme).toBe('dark'); // still dark
    });
  });

  describe('body classes', () => {
    it('carries the active theme class set and clears the rest', () => {
      start(false);
      service.setTheme('light');
      expect(classes().contains('light-mode')).toBeTrue();
      expect(classes().contains('teamstarwolf-mode')).toBeFalse();
      expect(classes().contains('teamstarwolf-light-mode')).toBeFalse();

      // Brand light = light-mode + teamstarwolf-light-mode (both present).
      service.setTheme('teamstarwolf-light');
      expect(classes().contains('light-mode')).toBeTrue();
      expect(classes().contains('teamstarwolf-light-mode')).toBeTrue();
      expect(classes().contains('teamstarwolf-mode')).toBeFalse();

      service.setTheme('teamstarwolf');
      expect(classes().contains('teamstarwolf-light-mode')).toBeFalse();
      expect(classes().contains('light-mode')).toBeFalse();
      expect(classes().contains('teamstarwolf-mode')).toBeTrue();

      service.setTheme('dark');
      expect(classes().contains('light-mode')).toBeFalse();
      expect(classes().contains('teamstarwolf-mode')).toBeFalse();
      expect(classes().contains('teamstarwolf-light-mode')).toBeFalse();
    });
  });
});
