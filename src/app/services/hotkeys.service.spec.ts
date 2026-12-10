// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { TestBed } from '@angular/core/testing';
import { HotkeysService } from './hotkeys.service';
import { CommandPaletteService } from './command-palette.service';
import { HelpOverlayService } from './help-overlay.service';
import { OnboardingService } from './onboarding.service';
import { FilterService } from './filter.service';
import { PanelNavService } from './panel-nav.service';
import { MatrixControlService } from './matrix-control.service';

// The welcome overlay sits at the head of the Escape chain (it is the topmost
// layer). While it is open, one Escape closes only it — the palette, the help
// overlay and the selected technique are left alone — and the next Escape does
// what it does today.
describe('HotkeysService — Escape chain with the welcome overlay', () => {
  let service: HotkeysService;
  let onboarding: { isOpen: boolean; close: jasmine.Spy };
  let palette: { isOpen: boolean; close: jasmine.Spy };
  let help: { isOpen: boolean; close: jasmine.Spy };
  let filterService: { selectTechnique: jasmine.Spy; clearAll: jasmine.Spy };

  const esc = (): void =>
    (service as unknown as { onKeydown(e: KeyboardEvent): void }).onKeydown(
      new KeyboardEvent('keydown', { key: 'Escape' }),
    );

  beforeEach(() => {
    onboarding = { isOpen: false, close: jasmine.createSpy('onboarding.close') };
    palette = { isOpen: false, close: jasmine.createSpy('palette.close') };
    help = { isOpen: false, close: jasmine.createSpy('help.close') };
    filterService = {
      selectTechnique: jasmine.createSpy('selectTechnique'),
      clearAll: jasmine.createSpy('clearAll'),
    };
    TestBed.configureTestingModule({
      providers: [
        HotkeysService,
        { provide: OnboardingService, useValue: onboarding },
        { provide: CommandPaletteService, useValue: palette },
        { provide: HelpOverlayService, useValue: help },
        { provide: FilterService, useValue: filterService },
        { provide: PanelNavService, useValue: { open: jasmine.createSpy(), toggle: jasmine.createSpy() } },
        { provide: MatrixControlService, useValue: { expandAll: jasmine.createSpy() } },
      ],
    });
    service = TestBed.inject(HotkeysService);
  });

  it('while the welcome overlay is open, Escape closes only it', () => {
    onboarding.isOpen = true;
    esc();
    expect(onboarding.close).toHaveBeenCalledTimes(1);
    expect(filterService.selectTechnique).not.toHaveBeenCalled();
    expect(palette.close).not.toHaveBeenCalled();
    expect(help.close).not.toHaveBeenCalled();
  });

  it('with the overlay open, Escape does not close an open palette', () => {
    onboarding.isOpen = true;
    palette.isOpen = true;
    esc();
    expect(onboarding.close).toHaveBeenCalledTimes(1);
    expect(palette.close).not.toHaveBeenCalled();
  });

  it('with the overlay open, Escape does not close an open help layer', () => {
    onboarding.isOpen = true;
    help.isOpen = true;
    esc();
    expect(onboarding.close).toHaveBeenCalledTimes(1);
    expect(help.close).not.toHaveBeenCalled();
  });

  it('leaves the technique selected on the first Escape, and deselects it on the second', () => {
    onboarding.isOpen = true;
    onboarding.close.and.callFake(() => {
      onboarding.isOpen = false;
    });
    esc(); // first: closes the overlay, nothing else
    expect(filterService.selectTechnique).not.toHaveBeenCalled();
    esc(); // second: overlay gone, deselect as usual
    expect(filterService.selectTechnique).toHaveBeenCalledOnceWith(null);
  });
});
