// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { Component, ChangeDetectionStrategy, ChangeDetectorRef, inject, OnInit, OnDestroy } from '@angular/core';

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

@Component({
  selector: 'app-onboarding',
  standalone: true,
  imports: [FormsModule],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './onboarding.component.html',
  styleUrl: './onboarding.component.scss',
})
export class OnboardingComponent implements OnInit, OnDestroy {
  private readonly STORAGE_KEY = 'onboarding-completed';
  private panelNav = inject(PanelNavService);
  private startPresets = inject(StartPresetService);
  private onboarding = inject(OnboardingService);
  private cdr = inject(ChangeDetectorRef);

  visible = !localStorage.getItem(this.STORAGE_KEY);
  currentStep = 0;
  dontShowAgain = false;

  /** Element that held focus when the overlay opened, restored when it is dismissed. */
  private previouslyFocused: HTMLElement | null = null;

  ngOnInit(): void {
    if (this.visible) {
      this.previouslyFocused = document.activeElement as HTMLElement | null;
      // The overlay is the topmost layer: register with the global keyboard
      // service so one Escape closes it (and nothing beneath it) through dismiss().
      this.onboarding.register(() => this.dismiss());
    }
  }

  ngOnDestroy(): void {
    this.onboarding.markClosed();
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

  /** Close without proceeding (backdrop, ×, or Escape): honour "Don't show again" and return focus. */
  dismiss(): void {
    if (!this.visible) return;
    this.visible = false;
    if (this.dontShowAgain) {
      localStorage.setItem(this.STORAGE_KEY, 'true');
    }
    this.onboarding.markClosed();
    // Escape closes through the global keyboard service, outside this OnPush
    // component's own event bindings, so mark it to re-render the @if (visible).
    this.cdr.markForCheck();
    this.restoreFocus();
  }

  getStarted(): void {
    localStorage.setItem(this.STORAGE_KEY, 'true');
    this.visible = false;
    this.onboarding.markClosed();
    this.cdr.markForCheck();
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
