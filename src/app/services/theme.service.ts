// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { Injectable } from '@angular/core';
import { BehaviorSubject, Observable } from 'rxjs';
import { distinctUntilChanged, map } from 'rxjs/operators';

/**
 * A theme is one (palette × scheme) pair. Two palettes:
 *   - TeamStarWolf ("Radar") brand — the shared cross-site token palette,
 *     the first-visit default, in a dark and a light variant.
 *   - Navi's own "classic" palette — the pre-unification dark and light,
 *     kept as extra choices in Settings so nobody loses the look they picked.
 * Two schemes: 'dark' and 'light'. The toolbar control flips the SCHEME of the
 * active palette (a two-state light/dark toggle, like the other TeamStarWolf
 * sites); the palette is chosen in Settings.
 */
export type Theme = 'teamstarwolf' | 'teamstarwolf-light' | 'dark' | 'light';
export type Scheme = 'light' | 'dark';
export type Palette = 'teamstarwolf' | 'navi';

/** The palette shown to a first-time visitor (brand), scheme set by the OS. */
export const DEFAULT_PALETTE: Palette = 'teamstarwolf';

/** (palette, scheme) → theme. */
const THEME_BY: Record<Palette, Record<Scheme, Theme>> = {
  teamstarwolf: { dark: 'teamstarwolf', light: 'teamstarwolf-light' },
  navi: { dark: 'dark', light: 'light' },
};

/** The scheme (light/dark) a theme belongs to. */
export function schemeOf(theme: Theme): Scheme {
  return theme === 'light' || theme === 'teamstarwolf-light' ? 'light' : 'dark';
}

/** The palette (brand/classic) a theme belongs to. */
export function paletteOf(theme: Theme): Palette {
  return theme === 'teamstarwolf' || theme === 'teamstarwolf-light' ? 'teamstarwolf' : 'navi';
}

/** The stored theme. Written only on an explicit pick. */
export const THEME_STORAGE_KEY = 'mitre-nav-theme';
/**
 * Marks the stored theme as the user's own choice. Before D13 every first visit
 * wrote 'light' to THEME_STORAGE_KEY on its own, so a stored 'light' without
 * this marker is that old default, not a choice, and the OS decides instead.
 */
export const THEME_EXPLICIT_KEY = 'mitre-nav-theme-explicit';

/**
 * The body class(es) each theme carries. Navi's classic 'dark' is the bare
 * :root default (none). TeamStarWolf Light carries BOTH 'light-mode' — so every
 * component's `:host-context(body.light-mode)` light override fires on the
 * light surface — AND 'teamstarwolf-light-mode', which re-points the palette to
 * the brand values on top (its block wins by source order).
 */
const THEME_CLASS: Record<Theme, readonly string[]> = {
  dark: [],
  light: ['light-mode'],
  teamstarwolf: ['teamstarwolf-mode'],
  'teamstarwolf-light': ['light-mode', 'teamstarwolf-light-mode'],
};

/** Every theme class, cleared before the active theme's set is applied. */
const ALL_THEME_CLASSES = ['light-mode', 'teamstarwolf-mode', 'teamstarwolf-light-mode'] as const;

/** The browser-chrome colour (<meta name="theme-color">) each theme's page bg. */
const THEME_META_COLOR: Record<Theme, string> = {
  dark: '#101012',
  light: '#fafafa',
  teamstarwolf: '#0a0a12',
  'teamstarwolf-light': '#f4f3fa',
};

const DARK_QUERY = '(prefers-color-scheme: dark)';

/**
 * Theme state. Owns the body theme class and the persisted choice so the
 * toolbar toggle, the palette commands and Settings share one implementation.
 *
 * Plan E1.5, decision D13 (release-1 unification): the scheme follows the
 * operating system until the user picks a theme, and an explicit choice always
 * wins. Following the OS writes nothing to storage, so a later OS change is
 * still followed. A first-time visitor is shown the TeamStarWolf brand palette
 * in the OS's light or dark scheme; Navi's classic palettes are reached from
 * Settings and, once chosen, win like any other explicit choice.
 */
@Injectable({ providedIn: 'root' })
export class ThemeService {
  private themeSubject = new BehaviorSubject<Theme>('teamstarwolf');
  /** The active theme. */
  theme$: Observable<Theme> = this.themeSubject.asObservable();
  /**
   * True for either light scheme (classic Light or TeamStarWolf Light). The
   * cell/legend colourers paint a binary light/dark data palette off this, so
   * both light themes get the light data treatment and both dark themes the dark.
   */
  isLight$: Observable<boolean> = this.theme$.pipe(
    map((t) => schemeOf(t) === 'light'),
    distinctUntilChanged(),
  );

  private media: MediaQueryList | null = null;
  private readonly onOsChange = (e: MediaQueryListEvent): void =>
    this.apply(THEME_BY[DEFAULT_PALETTE][e.matches ? 'dark' : 'light']);

  get theme(): Theme {
    return this.themeSubject.value;
  }

  /** The active scheme (light/dark). */
  get scheme(): Scheme {
    return schemeOf(this.themeSubject.value);
  }

  /** The active palette (TeamStarWolf brand / Navi classic). */
  get palette(): Palette {
    return paletteOf(this.themeSubject.value);
  }

  get isLight(): boolean {
    return this.scheme === 'light';
  }

  /** True while the scheme comes from the OS rather than a stored user choice. */
  get followsOs(): boolean {
    return this.media !== null;
  }

  /**
   * Applies the theme. Called once at startup. A stored user choice wins;
   * otherwise the brand palette is shown in the OS colour scheme and later OS
   * changes are followed.
   */
  init(): void {
    const choice = this.storedChoice();
    if (choice) {
      this.stopFollowingOs();
      this.apply(choice);
      return;
    }
    this.followOs();
  }

  /** An explicit user choice: applies the theme, stores it and stops following the OS. */
  setTheme(theme: Theme): void {
    this.stopFollowingOs();
    this.apply(theme);
    this.persist(theme);
  }

  /**
   * Flips the active palette's scheme (the toolbar's two-state light/dark
   * control). Dark ↔ Light within whichever palette is active.
   */
  toggleScheme(): void {
    const t = this.themeSubject.value;
    this.setTheme(THEME_BY[paletteOf(t)][schemeOf(t) === 'dark' ? 'light' : 'dark']);
  }

  /** Switches palette (Settings), keeping the current light/dark scheme. */
  setPalette(palette: Palette): void {
    this.setTheme(THEME_BY[palette][this.scheme]);
  }

  /**
   * The user's stored choice, or null when there is none.
   *
   * Migration: a legacy 'dark' counts as a choice because since light became
   * the default (v0.10) only the toggle could store 'dark'; it maps to Navi's
   * classic dark, the look that user had. A 'light', 'teamstarwolf' or
   * 'teamstarwolf-light' counts only with the explicit marker — a stored
   * 'light' without it is the pre-D13 automatic default, and the brand values
   * are only ever written together with the marker.
   */
  private storedChoice(): Theme | null {
    try {
      const stored = localStorage.getItem(THEME_STORAGE_KEY);
      if (stored === 'dark') return 'dark';
      const explicit = localStorage.getItem(THEME_EXPLICIT_KEY) === '1';
      if (explicit && (stored === 'light' || stored === 'teamstarwolf' || stored === 'teamstarwolf-light')) {
        return stored;
      }
    } catch {
      /* storage unavailable */
    }
    return null;
  }

  private persist(theme: Theme): void {
    try {
      localStorage.setItem(THEME_STORAGE_KEY, theme);
      localStorage.setItem(THEME_EXPLICIT_KEY, '1');
    } catch {
      /* storage unavailable */
    }
  }

  private followOs(): void {
    let media: MediaQueryList | null = null;
    try {
      media = typeof window.matchMedia === 'function' ? window.matchMedia(DARK_QUERY) : null;
    } catch {
      media = null;
    }
    // No media query support: the brand light theme, the pre-D13 light default's heir.
    this.apply(media ? THEME_BY[DEFAULT_PALETTE][media.matches ? 'dark' : 'light'] : THEME_BY[DEFAULT_PALETTE].light);
    if (media && typeof media.addEventListener === 'function') {
      this.stopFollowingOs();
      this.media = media;
      media.addEventListener('change', this.onOsChange);
    }
  }

  private stopFollowingOs(): void {
    this.media?.removeEventListener('change', this.onOsChange);
    this.media = null;
  }

  private apply(theme: Theme): void {
    this.themeSubject.next(theme);
    const body = document.body;
    for (const cls of ALL_THEME_CLASSES) body.classList.remove(cls);
    for (const cls of THEME_CLASS[theme]) body.classList.add(cls);
    // Keep the mobile browser-chrome colour in step with the theme's page bg.
    try {
      document.querySelector('meta[name="theme-color"]')?.setAttribute('content', THEME_META_COLOR[theme]);
    } catch {
      /* no document head */
    }
  }
}
