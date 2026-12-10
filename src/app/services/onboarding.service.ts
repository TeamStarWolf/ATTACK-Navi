// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { Injectable } from '@angular/core';
import { BehaviorSubject, Observable } from 'rxjs';

/**
 * Open/close coordination for the welcome overlay (the first-visit onboarding
 * card). It is the topmost layer on screen (z-index 9999), so it sits at the
 * head of HotkeysService's Escape chain — ahead of the palette and help — and
 * the matrix grid's own Escape stands down while it is open.
 *
 * Like CommandPaletteService / HelpOverlayService, the open state is a
 * BehaviorSubject-backed `open$` with a synchronous `isOpen` getter. It differs
 * in one way: closing the overlay must honour the "Don't show again" checkbox
 * and return focus, both of which live in the component — so the live overlay
 * also registers its own close handler here, and `close()` runs that handler.
 */
@Injectable({ providedIn: 'root' })
export class OnboardingService {
  private openSubject = new BehaviorSubject<boolean>(false);
  open$: Observable<boolean> = this.openSubject.asObservable();

  private closeFn: (() => void) | null = null;

  /** True while the welcome overlay is on screen. */
  get isOpen(): boolean {
    return this.openSubject.value;
  }

  /** The live overlay registers its own close handler while it is visible. */
  register(close: () => void): void {
    this.closeFn = close;
    this.openSubject.next(true);
  }

  /** The overlay tells the service it has left the screen. */
  markClosed(): void {
    this.closeFn = null;
    this.openSubject.next(false);
  }

  /** Close the overlay through its own path (honours "Don't show again", restores focus). */
  close(): void {
    this.closeFn?.();
  }
}
