// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { TestBed, ComponentFixture } from '@angular/core/testing';
import { OnboardingComponent } from './onboarding.component';
import { FilterService } from '../../services/filter.service';
import { StartPresetService } from '../../services/start-preset.service';
import { OnboardingService } from '../../services/onboarding.service';
import { START_PRESETS } from '../../models/start-presets';
import { textContrast } from '../../testing/contrast';
import { defaultRailSections } from '../nav-rail/nav-rail.component';

describe('OnboardingComponent', () => {
  let component: OnboardingComponent;
  let fixture: ComponentFixture<OnboardingComponent>;
  let applyPreset: jasmine.Spy;

  beforeEach(() => {
    localStorage.clear();
    applyPreset = jasmine.createSpy('apply');
    TestBed.configureTestingModule({
      imports: [OnboardingComponent],
      providers: [
        { provide: FilterService, useValue: { setActivePanel: jasmine.createSpy('setActivePanel') } },
        { provide: StartPresetService, useValue: { presets: START_PRESETS, apply: applyPreset } },
      ],
    });
    fixture = TestBed.createComponent(OnboardingComponent);
    component = fixture.componentInstance;
  });

  afterEach(() => localStorage.clear());

  it('shows on first visit', () => {
    expect(component.visible).toBe(true);
  });

  it('exposes 4 quick-start cards', () => {
    expect(component.quickCards.length).toBe(4);
    expect(component.totalSteps).toBe(3);
  });

  it('exposes the role presets from the service', () => {
    expect(component.rolePresets).toBe(START_PRESETS);
  });

  it('chooseRole applies the preset and completes onboarding', () => {
    component.chooseRole(START_PRESETS[0].id);
    expect(applyPreset).toHaveBeenCalledWith(START_PRESETS[0].id);
    expect(component.visible).toBe(false);
    expect(localStorage.getItem('onboarding-completed')).toBe('true');
  });

  it('renders a card for every role preset on the last step', () => {
    component.currentStep = 2;
    fixture.detectChanges();
    const cards = fixture.nativeElement.querySelectorAll('.role-card');
    expect(cards.length).toBe(START_PRESETS.length);
  });

  // The welcome step describes the rail as it is: three labelled sections with
  // their default workspaces in order, and Help and Settings at the bottom.
  describe('welcome step describes the current rail', () => {
    const welcomeText = (): string => {
      component.currentStep = 0;
      fixture.detectChanges();
      return (fixture.nativeElement.querySelector('.step-content')?.textContent ?? '').replace(/\s+/g, ' ');
    };

    it('names each rail section with its workspaces in the default order', () => {
      const text = welcomeText();
      const sections = defaultRailSections();
      expect(sections.length).toBe(3);
      for (const s of sections) expect(text).toContain(`${s.label} (${s.items.join(', ')})`);
      expect(text).toContain('Help and Settings sit at the bottom of the rail');
    });

    it('no longer gives a flat workspace list or count', () => {
      expect(welcomeText()).not.toMatch(/\b(ten|nine|eleven|\d+) workspaces\b/i);
    });
  });

  describe('nextStep / prevStep', () => {
    it('advances current step but never past the last', () => {
      component.nextStep();
      expect(component.currentStep).toBe(1);
      component.nextStep();
      component.nextStep();
      component.nextStep(); // overshoot
      expect(component.currentStep).toBe(component.totalSteps - 1);
    });

    it('rewinds but never before 0', () => {
      component.nextStep();
      component.prevStep();
      expect(component.currentStep).toBe(0);
      component.prevStep(); // undershoot
      expect(component.currentStep).toBe(0);
    });
  });

  // The welcome overlay is the topmost layer, so Escape is handled by the one
  // global keyboard listener (HotkeysService), which calls OnboardingService.close()
  // — routed here to dismiss(). Closing returns focus to wherever it was before the
  // overlay opened, or to the matrix landmark on first visit. (HotkeysService's own
  // spec proves one Escape closes only the overlay and nothing beneath it.)
  describe('global close via OnboardingService, and focus return', () => {
    let svc: OnboardingService;
    beforeEach(() => {
      svc = TestBed.inject(OnboardingService);
    });

    const nextButton = (): HTMLButtonElement =>
      fixture.nativeElement.querySelector('.btn-primary') as HTMLButtonElement;

    it('registers as the open overlay while visible, and unregisters when closed', () => {
      fixture.detectChanges(); // ngOnInit registers the close handler
      expect(svc.isOpen).toBe(true);
      component.dismiss();
      expect(svc.isOpen).toBe(false);
      expect(component.visible).toBe(false);
    });

    it('the global close returns focus to the element that held it when the overlay opened', () => {
      const prior = document.createElement('button');
      document.body.appendChild(prior);
      prior.focus();
      fixture.detectChanges(); // ngOnInit captures `prior` and registers
      nextButton().focus(); // focus moves INTO the overlay
      expect(document.activeElement).toBe(nextButton());
      svc.close(); // the Escape path: HotkeysService -> OnboardingService.close -> dismiss
      expect(component.visible).toBe(false);
      expect(document.activeElement).toBe(prior);
      prior.remove();
    });

    it('on first visit (nothing held focus), the global close lands focus on the matrix landmark', () => {
      const landmark = document.createElement('div');
      landmark.id = 'matrix-content';
      landmark.tabIndex = 0;
      document.body.appendChild(landmark);
      (document.activeElement as HTMLElement | null)?.blur(); // body holds focus
      fixture.detectChanges(); // ngOnInit: no prior focus, so the landmark is used
      nextButton().focus(); // focus inside the overlay
      svc.close();
      expect(component.visible).toBe(false);
      expect(document.activeElement).toBe(landmark);
      landmark.remove();
    });

    it('dismiss() is a no-op when the overlay is already closed', () => {
      component.visible = false;
      const prior = document.createElement('button');
      document.body.appendChild(prior);
      prior.focus();
      component.dismiss();
      expect(component.visible).toBe(false);
      expect(document.activeElement).toBe(prior); // focus untouched
      prior.remove();
    });
  });

  // The welcome overlay is a modal dialog (matching the lens definition card): it
  // names itself from its heading, moves focus inside on open, traps Tab, makes the
  // page behind inert, and owns Escape locally — so the one keypress closes only
  // this overlay and reaches no document-level Escape listener beneath it.
  describe('modal dialog behaviour', () => {
    const FOCUSABLE =
      'a[href], button:not([disabled]), input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';
    const card = (): HTMLElement => fixture.nativeElement.querySelector('.onboarding-card') as HTMLElement;

    it('is a named modal dialog (role, aria-modal, labelled by the visible step heading)', () => {
      fixture.detectChanges();
      const dlg = card();
      expect(dlg.getAttribute('role')).toBe('dialog');
      expect(dlg.getAttribute('aria-modal')).toBe('true');
      const labelId = dlg.getAttribute('aria-labelledby');
      expect(labelId).toBe('onboarding-title');
      const heading = fixture.nativeElement.querySelector('#' + labelId) as HTMLElement | null;
      expect((heading?.textContent ?? '').trim().length).toBeGreaterThan(0);
    });

    it('moves focus into the dialog when it opens', () => {
      fixture.detectChanges(); // ngOnInit + ngAfterViewChecked move focus in
      // Fails if the focus-in call (moveFocusIn) is removed: focus would stay outside.
      expect(card().contains(document.activeElement)).toBe(true);
    });

    it('Tab from the last control wraps back to the first (focus trap)', () => {
      fixture.detectChanges();
      const dlg = card();
      const focusable = Array.from(dlg.querySelectorAll<HTMLElement>(FOCUSABLE));
      expect(focusable.length).toBeGreaterThan(1);
      const first = focusable[0];
      focusable[focusable.length - 1].focus();
      dlg.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }));
      // Fails if the Tab trap is removed: focus would stay on the last control.
      expect(document.activeElement).toBe(first);
    });

    it('Shift+Tab from the first control wraps to the last (focus trap)', () => {
      fixture.detectChanges();
      const dlg = card();
      const focusable = Array.from(dlg.querySelectorAll<HTMLElement>(FOCUSABLE));
      expect(focusable.length).toBeGreaterThan(1);
      const last = focusable[focusable.length - 1];
      focusable[0].focus();
      dlg.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }),
      );
      // Fails if the Shift+Tab branch (last.focus()) is removed: focus stays on the first control.
      expect(document.activeElement).toBe(last);
    });

    it('a step change that drops focus outside the dialog pulls it back inside', () => {
      fixture.detectChanges(); // open: focus moves in
      const dlg = card();
      // In a real browser, advancing a step destroys the focused Next/Back button
      // and focus falls to <body>; the headless test env instead re-homes focus
      // onto the replacement control, so stand in for the dropped state directly
      // by moving focus to an element outside the dialog before the step change.
      const outside = document.createElement('button');
      document.body.appendChild(outside);
      outside.focus();
      expect(dlg.contains(document.activeElement)).toBe(false);
      component.nextStep();
      fixture.detectChanges(); // ngAfterViewChecked sees focus outside and recovers it
      // Fails if the step-change refocus (ngAfterViewChecked's root.focus()) is removed:
      // focus would stay on the outside element.
      expect(dlg.contains(document.activeElement)).toBe(true);
      outside.remove();
    });

    // After a step change the recovery lands focus on the dialog surface (root).
    // From there the trap must still wrap in both directions — the inert background
    // offers nothing to land on, so without this the press leaves for browser chrome.
    const focusDialogSurfaceViaStepChange = (dlg: HTMLElement): void => {
      const outside = document.createElement('button');
      document.body.appendChild(outside);
      outside.focus();
      component.nextStep();
      fixture.detectChanges(); // recovery focuses the dialog root (the surface)
      outside.remove();
      expect(document.activeElement).toBe(dlg); // on the surface, not a control
    };

    it('Shift+Tab from the dialog surface (after a step change) wraps to the last control', () => {
      fixture.detectChanges();
      const dlg = card();
      focusDialogSurfaceViaStepChange(dlg);
      const focusable = Array.from(dlg.querySelectorAll<HTMLElement>(FOCUSABLE));
      const last = focusable[focusable.length - 1];
      dlg.dispatchEvent(
        new KeyboardEvent('keydown', { key: 'Tab', shiftKey: true, bubbles: true, cancelable: true }),
      );
      // Fails if `active === root` is dropped from the backward-wrap condition:
      // the surface matches neither first nor outside, so focus stays on the surface.
      expect(document.activeElement).toBe(last);
    });

    it('Tab from the dialog surface (after a step change) moves to the first control', () => {
      fixture.detectChanges();
      const dlg = card();
      focusDialogSurfaceViaStepChange(dlg);
      const first = dlg.querySelector<HTMLElement>(FOCUSABLE)!;
      dlg.dispatchEvent(new KeyboardEvent('keydown', { key: 'Tab', bubbles: true, cancelable: true }));
      // Fails if `active === root` is dropped from the forward-wrap condition.
      expect(document.activeElement).toBe(first);
    });

    it('closes only this overlay on Escape — no document-level listener also fires', () => {
      fixture.detectChanges();
      const sentinel = jasmine.createSpy('document-escape'); // stands in for any doc-level Escape listener
      document.addEventListener('keydown', sentinel);
      const inner = card().querySelector('button') as HTMLElement; // a control inside the trapped dialog
      inner.focus();
      inner.dispatchEvent(new KeyboardEvent('keydown', { key: 'Escape', bubbles: true, cancelable: true }));
      document.removeEventListener('keydown', sentinel);
      expect(component.visible).toBe(false); // the overlay closed
      // Fails if onKeydown stops calling stopPropagation(): a second (document-level)
      // listener would then act on the same Escape.
      expect(sentinel).not.toHaveBeenCalled();
    });

    it('finishing with Get Started returns focus (it was dropped on <body> before)', () => {
      const landmark = document.createElement('div');
      landmark.id = 'matrix-content';
      landmark.tabIndex = 0;
      document.body.appendChild(landmark);
      (document.activeElement as HTMLElement | null)?.blur(); // first visit: nothing held focus
      fixture.detectChanges();
      (fixture.nativeElement.querySelector('.btn-primary') as HTMLElement).focus(); // focus inside the overlay
      component.getStarted();
      expect(component.visible).toBe(false);
      // Fails if getStarted stops calling restoreFocus(): focus would stay on the
      // removed button / fall to <body>.
      expect(document.activeElement).toBe(landmark);
      landmark.remove();
    });
  });

  // While the overlay is open the rest of the page is inert (not Tab-reachable,
  // hidden from assistive tech), and that is lifted on every close path. This
  // covers the host's own siblings and the index.html skip link, which is a
  // body-level sibling of <app-root> — outside the overlay's parent.
  describe('the background is inert only while the overlay is open', () => {
    let sibling: HTMLElement;

    beforeEach(() => {
      sibling = document.createElement('div');
      const host = fixture.nativeElement as HTMLElement;
      host.parentElement!.insertBefore(sibling, host); // a sibling of the overlay host
      fixture.detectChanges(); // open → the inert sweep runs
    });

    afterEach(() => sibling.remove());

    it('inerts a sibling while open (fails if setBackgroundInert stops setting inert)', () => {
      expect(sibling.hasAttribute('inert')).toBe(true);
    });

    it('lifts inert on dismiss', () => {
      component.dismiss();
      expect(sibling.hasAttribute('inert')).toBe(false);
    });

    it('lifts inert on getStarted', () => {
      component.getStarted();
      expect(sibling.hasAttribute('inert')).toBe(false);
    });

    it('lifts inert when the overlay is destroyed (ngOnDestroy)', () => {
      fixture.destroy();
      expect(sibling.hasAttribute('inert')).toBe(false);
    });

    it('inerts the skip link, which lives outside the overlay’s parent (index.html, body-level)', () => {
      // Reparent the host under a wrapper so the skip link is NOT a sibling of the
      // host — exactly as in the app, where <app-onboarding> sits inside <app-root>
      // and the skip link is a body-level sibling of <app-root>. The generic sibling
      // sweep then covers only the wrapper's children, so the skip link proves the
      // dedicated body-level branch.
      const host = fixture.nativeElement as HTMLElement;
      const wrapper = document.createElement('div');
      document.body.appendChild(wrapper);
      wrapper.appendChild(host); // host.parentElement is now the wrapper
      const skip = document.createElement('a');
      skip.className = 'skip-link';
      skip.href = '#matrix-content';
      document.body.appendChild(skip); // body-level, outside the wrapper
      fixture.detectChanges(); // re-sweep

      // Fails if the dedicated skip-link branch is removed: nothing else reaches it.
      expect(skip.hasAttribute('inert')).toBe(true);
      component.dismiss();
      expect(skip.hasAttribute('inert')).toBe(false);

      skip.remove();
      wrapper.remove();
    });
  });

  // Plan E1.5, light-mode leak 1: the onboarding titles were a fixed near-white
  // (#f0f4f8) that vanished on the light card (1.0:1). Every text node of every
  // step now reads at 4.5:1 or better in both themes.
  describe('text contrast in both themes (E1.5)', () => {
    afterEach(() => document.body.classList.remove('light-mode'));

    for (const theme of ['dark', 'light'] as const) {
      it(`titles, copy and buttons are >= 4.5:1 on every step in the ${theme} theme`, () => {
        document.body.classList.toggle('light-mode', theme === 'light');
        const failures: string[] = [];
        for (let step = 0; step < component.totalSteps; step++) {
          component.currentStep = step;
          fixture.detectChanges();
          const nodes = fixture.nativeElement.querySelectorAll('.step-title, .step-desc, .btn-primary, .btn-secondary');
          expect(nodes.length).toBeGreaterThan(0);
          for (const el of Array.from(nodes) as Element[]) {
            const ratio = textContrast(el);
            if (ratio < 4.5) failures.push(`step ${step} .${el.className}: ${ratio.toFixed(2)}:1`);
          }
        }
        expect(failures).toEqual([]);
      });
    }
  });
});
