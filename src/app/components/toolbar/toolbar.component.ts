// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import {
  Component,
  Input,
  Output,
  EventEmitter,
  OnInit,
  AfterViewInit,
  OnDestroy,
  ChangeDetectionStrategy,
  ChangeDetectorRef,
  ElementRef,
  ViewChild,
} from '@angular/core';

import { FormsModule } from '@angular/forms';
import { Router, RouterLink } from '@angular/router';
import { Subscription } from 'rxjs';
import { Technique } from '../../models/technique';
import { FilterService } from '../../services/filter.service';
import { DataService, AttackDomain, AttackUpdateState } from '../../services/data.service';
import { CommandPaletteService } from '../../services/command-palette.service';
import { ThemeService, Theme, Scheme, schemeOf } from '../../services/theme.service';
import { SavedViewsService, SavedView } from '../../services/saved-views.service';
import { IconComponent } from '../../shared/icons/icon.component';
import { VintageChipComponent } from '../vintage-chip/vintage-chip.component';

export const PLATFORMS = [
  'Windows', 'Linux', 'macOS', 'Azure AD', 'Office 365',
  'Google Workspace', 'SaaS', 'IaaS', 'Network', 'Containers', 'PRE',
];

export const PLATFORM_PILLS = [
  { name: 'Windows', icon: '🪟' },
  { name: 'Linux', icon: '🐧' },
  { name: 'macOS', icon: '🍎' },
  { name: 'IaaS', icon: '☁️' },
  { name: 'Containers', icon: '🐳' },
  { name: 'Network', icon: '🌐' },
  { name: 'Office 365', icon: '📧' },
  { name: 'SaaS', icon: '💼' },
  { name: 'Azure AD', icon: '🔷' },
  { name: 'Google Workspace', icon: '📁' },
];

/**
 * The global top bar. Matrix-scoped controls (technique/mitigation search,
 * platform/source/status filters, heatmap dropdown, exports menu) moved
 * into MatrixControlsComponent and the /reports Export Hub — this bar
 * carries only what applies everywhere: brand, domain + data source,
 * palette search, saved views, share, and theme.
 */
@Component({
  selector: 'app-toolbar',
  standalone: true,
  imports: [FormsModule, RouterLink, IconComponent, VintageChipComponent],
  changeDetection: ChangeDetectionStrategy.OnPush,
  templateUrl: './toolbar.component.html',
  styleUrl: './toolbar.component.scss',
})
export class ToolbarComponent implements OnInit, AfterViewInit, OnDestroy {
  @Input() techniques: Technique[] = [];
  @Input() set currentDomain(value: AttackDomain) {
    this.attackDomain = value;
  }
  @Output() domainChange = new EventEmitter<AttackDomain>();
  @Output() copyShareLink = new EventEmitter<void>();

  /** The active theme, driving the two-state light/dark control. */
  theme: Theme = 'teamstarwolf';

  /** The active light/dark scheme (the axis the toolbar control flips). */
  get scheme(): Scheme { return schemeOf(this.theme); }

  /** Icon for the state the button switches TO: dark now → sun, light now → moon. */
  get themeIcon(): string { return this.scheme === 'dark' ? 'sun' : 'moon'; }

  /**
   * The control's accessible name and title, worded exactly as the other
   * TeamStarWolf sites (unification rule R4): it names the action, not a status.
   */
  get themeToggleLabel(): string {
    return this.scheme === 'dark' ? 'Switch to the light theme' : 'Switch to the dark theme';
  }

  attackDomain: AttackDomain = 'enterprise';
  /** "Check for ATT&CK update" state for the domain on screen (decision D2). */
  update: AttackUpdateState = { status: 'idle' };
  /** The pinned (bundled) ATT&CK release of the domain on screen. */
  pinnedVersion = '';
  loading = false;

  // Saved views
  views: SavedView[] = [];
  showViewsMenu = false;
  showSaveDialog = false;
  newViewName = '';
  newViewDesc = '';

  /**
   * The middle (scrolling) zone, and which of its edges still has off-screen
   * controls. The zone only scrolls on phones (≤768 px); from 769 px up every
   * control fits, so there is nothing to fade. The fade is a directional cue
   * (CSS mask on the side that has more), so a mouse user can tell it scrolls.
   */
  @ViewChild('barScroll') private barScrollRef?: ElementRef<HTMLElement>;
  @ViewChild('updateOffer') private updateOfferRef?: ElementRef<HTMLElement>;
  @ViewChild('updateCheckBtn') private updateCheckBtnRef?: ElementRef<HTMLElement>;
  barEdge: 'none' | 'left' | 'right' | 'both' = 'none';
  private barResizeObs?: ResizeObserver;

  private subs = new Subscription();

  constructor(
    private filterService: FilterService,
    private dataService: DataService,
    private router: Router,
    private palette: CommandPaletteService,
    private themeService: ThemeService,
    private cdr: ChangeDetectorRef,
    private savedViewsService: SavedViewsService,
  ) {}

  ngOnInit(): void {
    this.subs.add(this.themeService.theme$.subscribe((t) => { this.theme = t; this.cdr.markForCheck(); }));
    this.subs.add(this.dataService.loading$.subscribe((l) => { this.loading = l; this.cdr.markForCheck(); }));
    this.subs.add(this.dataService.domain$.subscribe(() => {
      this.pinnedVersion = this.dataService.pinnedVersion();
      this.cdr.markForCheck();
    }));
    this.subs.add(this.dataService.update$.subscribe((u) => {
      this.update = u;
      this.cdr.markForCheck();
      // Re-place the (fixed) offer below the toolbar, aligned to its button,
      // once Angular has rendered the open panel.
      if (u.status !== 'idle') setTimeout(() => this.positionUpdateOffer());
    }));
    this.subs.add(this.savedViewsService.views$.subscribe(views => { this.views = views; this.cdr.markForCheck(); }));
  }

  ngAfterViewInit(): void {
    // A ResizeObserver fires on observe and on every width change, after layout
    // with correct dimensions — so the fade shows as soon as the zone overflows
    // (phones), without depending on a window resize event firing.
    const el = this.barScrollRef?.nativeElement;
    if (el && typeof ResizeObserver !== 'undefined') {
      this.barResizeObs = new ResizeObserver(() => this.updateBarEdge());
      this.barResizeObs.observe(el);
    }
    this.updateBarEdge();
  }

  ngOnDestroy(): void {
    this.subs.unsubscribe();
    this.barResizeObs?.disconnect();
  }

  /** Recompute which edge of the middle zone has off-screen controls. */
  updateBarEdge(): void {
    const el = this.barScrollRef?.nativeElement;
    if (!el) return;
    const max = el.scrollWidth - el.clientWidth;
    const atStart = el.scrollLeft <= 1;
    const atEnd = el.scrollLeft >= max - 1;
    const edge = max <= 1 ? 'none' : atStart ? 'right' : atEnd ? 'left' : 'both';
    if (edge !== this.barEdge) {
      this.barEdge = edge;
      this.cdr.markForCheck();
    }
    // The offer is fixed and its button lives in this scroller, so a scroll or a
    // resize moves the button — keep the open offer aligned to it.
    this.positionUpdateOffer();
  }

  /**
   * Place the (position: fixed) "Check for ATT&CK update" offer just below the
   * toolbar's MEASURED bottom edge, left-aligned to the button that opened it,
   * and clamped inside the viewport. Fixed is required because the button sits
   * in the overflow scroller, which would clip an absolutely-positioned panel;
   * measuring avoids assuming the toolbar starts at the top of the window (a
   * 44px platform bar sits above it).
   */
  private positionUpdateOffer(): void {
    const offer = this.updateOfferRef?.nativeElement;
    const btn = this.updateCheckBtnRef?.nativeElement;
    const bar = this.barScrollRef?.nativeElement?.parentElement; // the <header>
    if (!offer || !btn || !bar || this.update.status === 'idle') return;
    const barBottom = bar.getBoundingClientRect().bottom;
    const btnLeft = btn.getBoundingClientRect().left;
    const width = offer.offsetWidth || 320;
    const margin = 8;
    const left = Math.max(margin, Math.min(btnLeft, window.innerWidth - width - margin));
    offer.style.top = `${Math.round(barBottom + 6)}px`;
    offer.style.left = `${Math.round(left)}px`;
    offer.style.right = 'auto';
  }

  openPalette(): void {
    this.palette.open();
  }

  /** Flip the active palette's scheme (the two-state light/dark control). */
  toggleTheme(): void {
    this.themeService.toggleScheme();
  }

  onDomainChange(): void {
    this.domainChange.emit(this.attackDomain);
  }

  /** Ask MITRE for a newer ATT&CK release; it is offered, never applied without a click. */
  checkForUpdate(): void {
    this.dataService.checkForUpdate();
  }

  /** Use the offered release for this session only. */
  applyUpdate(): void {
    this.dataService.applyUpdate();
  }

  dismissUpdate(): void {
    this.dataService.dismissUpdate();
  }

  revertToPinned(): void {
    this.dataService.revertToPinned();
  }

  saveView(): void {
    if (!this.newViewName.trim()) return;
    this.savedViewsService.saveCurrentView(this.newViewName.trim(), this.newViewDesc.trim());
    this.newViewName = '';
    this.newViewDesc = '';
    this.showSaveDialog = false;
    this.cdr.markForCheck();
  }

  restoreView(view: SavedView): void {
    this.savedViewsService.restoreView(view);
    this.showViewsMenu = false;
    // Saved views describe matrix filter state — show the result.
    void this.router.navigate(['/matrix'], { queryParamsHandling: 'preserve' });
  }

  deleteView(id: string): void {
    this.savedViewsService.deleteView(id);
    this.cdr.markForCheck();
  }

  formatViewDate(iso: string): string {
    try {
      const d = new Date(iso);
      return d.toLocaleDateString('en-US', { month: 'short', day: 'numeric' });
    } catch {
      return '';
    }
  }

  /** Returns a consistent daily technique selected by date-seeded index. */
  get techniqueOfDay(): Technique | null {
    if (!this.techniques.length) return null;
    const today = new Date();
    const seed = today.getFullYear() * 10000 + (today.getMonth() + 1) * 100 + today.getDate();
    return this.techniques[seed % this.techniques.length] ?? null;
  }

  selectTechniqueOfDay(): void {
    const t = this.techniqueOfDay;
    if (t) {
      this.filterService.setTechniqueQuery(t.attackId);
      void this.router.navigate(['/matrix'], { queryParamsHandling: 'preserve' });
    }
  }
}
