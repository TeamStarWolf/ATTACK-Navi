// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import {
  AfterViewChecked,
  Component,
  ChangeDetectionStrategy,
  ChangeDetectorRef,
  ElementRef,
  inject,
  OnInit,
  OnDestroy,
  ViewChild,
} from '@angular/core';

import { FormsModule } from '@angular/forms';
import { PanelNavService } from '../../services/panel-nav.service';
import { StartPresetService } from '../../services/start-preset.service';
import { OnboardingService } from '../../services/onboarding.service';
import { StartPreset } from '../../models/start-presets';

interface QuickStartCard {
  icon: string;
  label: string;
  panel: string;
}

/** Everything that can hold keyboard focus inside the dialog (same set as the lens card). */
const FOCUSABLE =
  'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/**
 * The first-visit welcome overlay, as a modal dialog (matching the lens
 * definition card): role="dialog" + aria-modal with a name from its heading,
 * focus moves in on open and Tab/Shift+Tab stay inside it, the rest of the page
 * is inert while it is open, Escape or the backdrop closes it, and focus returns
 * to where it was (or the matrix landmark on a first visit).
 *
 * Escape is handled here, on the dialog element, and stops propagating — so the
 * one keypress closes only this overlay and reaches none of the document-level
 * Escape listeners beneath it (the matrix grid, the viewpoint selector, the
 * palette/help chain in HotkeysService). The focus trap keeps focus inside the
 * dialog, so that keydown always originates here.
 */
@Component({
  selector: 'app-onboarding',
  standalone: true,
  imports: [FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './onboarding.component.html',
  styleUrl: './onboarding.component.scss',
})
export class OnboardingComponent implements OnInit, OnDestroy, AfterViewChecked {
  private readonly STORAGE_KEY = 'onboarding-completed';
  private panelNav = inject(PanelNavService);
  private startPresets = inject(StartPresetService);
  private onboarding = inject(OnboardingService);
  private cdr = inject(ChangeDetectorRef);
  private host = inject<ElementRef<HTMLElement>>(ElementRef);

  visible = !localStorage.getItem(this.STORAGE_KEY);
  currentStep = 0;
  dontShowAgain = false;

  /** The dialog surface: the focus-trap root and the Escape/Tab keydown target. */
  @ViewChild('dialog') private dialogRef?: ElementRef<HTMLElement>;

  /** Element that held focus when the overlay opened, restored when it is dismissed. */
  private previouslyFocused: HTMLElement | null = null;

  /** Siblings made inert while the overlay is open, restored on close. */
  private inerted: HTMLElement[] = [];

  /** Focus is moved into the dialog once per open (reset when it closes). */
  private focusMovedIn = false;

  ngOnInit(): void {
    if (this.visible) {
      this.previouslyFocused = document.activeElement as HTMLElement | null;
      // The overlay is the topmost layer: register with the global keyboard
      // service so the open state is tracked (the matrix grid stands down while
      // it is open) and a stray Escape still has a close path.
      this.onboarding.register(() => this.dismiss());
      this.setBackgroundInert(true);
    }
  }

  ngAfterViewChecked(): void {
    if (!this.visible) {
      this.focusMovedIn = false;
      return;
    }
    // Keep the background inert as the app's deferred siblings (the sidebar, the
    // palette and the help overlay load on `immediate`, after this overlay's
    // ngOnInit) render in. The sweep is idempotent, so this only adds newcomers.
    this.setBackgroundInert(true);
    // Move focus into the dialog once, the first time it renders. Resets when the
    // overlay closes so a later re-open traps focus again.
    if (this.focusMovedIn || !this.dialogRef) return;
    this.focusMovedIn = true;
    this.moveFocusIn();
  }

  ngOnDestroy(): void {
    this.setBackgroundInert(false);
    this.onboarding.markClosed();
  }

  /** Focus the first control in the dialog (the dialog itself if it has none). */
  private moveFocusIn(): void {
    const root = this.dialogRef?.nativeElement;
    if (!root) return;
    const first = root.querySelector<HTMLElement>(FOCUSABLE);
    (first ?? root).focus();
  }

  /**
   * Make everything behind the overlay inert while it is open: not reachable by
   * Tab and hidden from assistive technology. The overlay's own host is left
   * alone, so the dialog and backdrop stay interactive.
   */
  private setBackgroundInert(on: boolean): void {
    if (on) {
      const parent = this.host.nativeElement.parentElement;
      if (!parent) return;
      for (const el of Array.from(parent.children)) {
        if (el === this.host.nativeElement || !(el instanceof HTMLElement)) continue;
        // Idempotent, and never claim a sibling that was already inert on its own.
        if (el.hasAttribute('inert') || this.inerted.includes(el)) continue;
        el.setAttribute('inert', '');
        this.inerted.push(el);
      }
    } else {
      for (const el of this.inerted) el.removeAttribute('inert');
      this.inerted = [];
    }
  }

  private restoreFocus(): void {
    const prev = this.previouslyFocused;
    if (prev && prev !== document.body && prev.isConnected && typeof prev.focus === 'function') {
      prev.focus();
      return;
    }
    // First visit: the overlay auto-opened with no prior focus, so send focus to
    // the labelled matrix region (the skip-link target), falling back to the skip link.
    const landmark =
      document.getElementById('matrix-content') ??
      document.querySelector<HTMLElement>('.skip-link');
    landmark?.focus();
  }

  readonly totalSteps = 3;

  /** Role-based start presets (lens + workspace), shown on the last step. */
  readonly rolePresets: readonly StartPreset[] = this.startPresets.presets;

  readonly quickCards: QuickStartCard[] = [
    { icon: '\u{1F50D}', label: 'Run Assessment', panel: 'assessment' },
    { icon: '\u{1F4CA}', label: 'View Gaps', panel: 'gap-analysis' },
    { icon: '\u{1F6E1}', label: 'Browse Intel', panel: 'intelligence' },
    { icon: '\u{1F4E6}', label: 'Import Assets', panel: 'assets' },
  ];

  nextStep(): void {
    if (this.currentStep < this.totalSteps - 1) {
      this.currentStep++;
    }
  }

  prevStep(): void {
    if (this.currentStep > 0) {
      this.currentStep--;
    }
  }

  goToStep(step: number): void {
    this.currentStep = step;
  }

  /**
   * Escape closes only this overlay; Tab and Shift+Tab wrap inside it (focus
   * trap). stopPropagation keeps the keypress from reaching any document-level
   * Escape listener, so nothing beneath the overlay also acts.
   */
  onKeydown(event: KeyboardEvent): void {
    if (event.key === 'Escape') {
      event.preventDefault();
      event.stopPropagation();
      this.dismiss();
      return;
    }
    if (event.key !== 'Tab' || !this.dialogRef) return;
    const root = this.dialogRef.nativeElement;
    const focusable = Array.from(root.querySelectorAll<HTMLElement>(FOCUSABLE));
    if (!focusable.length) {
      event.preventDefault();
      return;
    }
    const first = focusable[0];
    const last = focusable[focusable.length - 1];
    const active = document.activeElement;
    const outside = !root.contains(active);
    if (event.shiftKey && (active === first || outside)) {
      event.preventDefault();
      last.focus();
    } else if (!event.shiftKey && (active === last || outside)) {
      event.preventDefault();
      first.focus();
    }
  }

  /** Close without proceeding (backdrop, ×, or Escape): honour "Don't show again" and return focus. */
  dismiss(): void {
    if (!this.visible) return;
    this.visible = false;
    if (this.dontShowAgain) {
      localStorage.setItem(this.STORAGE_KEY, 'true');
    }
    this.onboarding.markClosed();
    this.setBackgroundInert(false);
    // Escape closes through the global keyboard service, outside this OnPush
    // component's own event bindings, so mark it to re-render the @if (visible).
    this.cdr.markForCheck();
    this.restoreFocus();
  }

  /** Finish onboarding (Get Started, a role card, or a quick-start card). */
  getStarted(): void {
    if (!this.visible) return;
    localStorage.setItem(this.STORAGE_KEY, 'true');
    this.visible = false;
    this.onboarding.markClosed();
    this.setBackgroundInert(false);
    this.cdr.markForCheck();
    // Return focus so finishing by button never drops the keyboard user on <body>.
    this.restoreFocus();
  }

  openPanel(panel: string): void {
    this.panelNav.open(panel);
    this.getStarted();
  }

  /** Apply a role preset (lens + workspace), then finish onboarding. */
  chooseRole(id: string): void {
    this.startPresets.apply(id);
    this.getStarted();
  }
}
