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
  let palette: { isOpen: boolean; close: jasmine.Spy; open: jasmine.Spy; toggle: jasmine.Spy };
  let help: { isOpen: boolean; close: jasmine.Spy; toggle: jasmine.Spy };
  let filterService: { selectTechnique: jasmine.Spy; clearAll: jasmine.Spy };
  let panelNav: { open: jasmine.Spy; toggle: jasmine.Spy };
  let matrixControl: { expandAll: jasmine.Spy };

  const onKeydown = (init: KeyboardEventInit): void =>
    (service as unknown as { onKeydown(e: KeyboardEvent): void }).onKeydown(
      new KeyboardEvent('keydown', init),
    );
  const esc = (): void => onKeydown({ key: 'Escape' });

  beforeEach(() => {
    onboarding = { isOpen: false, close: jasmine.createSpy('onboarding.close') };
    palette = {
      isOpen: false,
      close: jasmine.createSpy('palette.close'),
      open: jasmine.createSpy('palette.open'),
      toggle: jasmine.createSpy('palette.toggle'),
    };
    help = {
      isOpen: false,
      close: jasmine.createSpy('help.close'),
      toggle: jasmine.createSpy('help.toggle'),
    };
    filterService = {
      selectTechnique: jasmine.createSpy('selectTechnique'),
      clearAll: jasmine.createSpy('clearAll'),
    };
    panelNav = { open: jasmine.createSpy('panelNav.open'), toggle: jasmine.createSpy('panelNav.toggle') };
    matrixControl = { expandAll: jasmine.createSpy('matrixControl.expandAll') };
    TestBed.configureTestingModule({
      providers: [
        HotkeysService,
        { provide: OnboardingService, useValue: onboarding },
        { provide: CommandPaletteService, useValue: palette },
        { provide: HelpOverlayService, useValue: help },
        { provide: FilterService, useValue: filterService },
        { provide: PanelNavService, useValue: panelNav },
        { provide: MatrixControlService, useValue: matrixControl },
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

  // While the welcome overlay is open it is modal: the only shortcut that acts is
  // its Escape close path. No other global shortcut fires — so nothing opens a
  // palette or help layer behind the (inert) overlay.
  describe('while the welcome overlay is open, no other global shortcut acts', () => {
    beforeEach(() => (onboarding.isOpen = true));

    it('Ctrl+K does not open the palette', () => {
      onKeydown({ key: 'k', ctrlKey: true });
      expect(palette.open).not.toHaveBeenCalled();
    });

    it('Ctrl+Shift+F does not toggle the palette', () => {
      onKeydown({ key: 'f', ctrlKey: true, shiftKey: true });
      expect(palette.toggle).not.toHaveBeenCalled();
    });

    it('Ctrl+E does not expand the matrix', () => {
      onKeydown({ key: 'e', ctrlKey: true });
      expect(matrixControl.expandAll).not.toHaveBeenCalled();
    });

    it('? does not open the help overlay', () => {
      onKeydown({ key: '?' });
      expect(help.toggle).not.toHaveBeenCalled();
    });

    it('single-key navigation (m) does not switch workspace', () => {
      onKeydown({ key: 'm' });
      expect(panelNav.open).not.toHaveBeenCalled();
    });

    it('once the overlay closes, shortcuts work again (Ctrl+K opens the palette)', () => {
      onboarding.isOpen = false;
      onKeydown({ key: 'k', ctrlKey: true });
      expect(palette.open).toHaveBeenCalledTimes(1);
    });
  });
});
