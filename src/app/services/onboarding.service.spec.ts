// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
import { TestBed } from '@angular/core/testing';
import { OnboardingService } from './onboarding.service';

describe('OnboardingService', () => {
  let service: OnboardingService;

  beforeEach(() => {
    TestBed.configureTestingModule({});
    service = TestBed.inject(OnboardingService);
  });

  it('starts closed: isOpen is false and open$ emits false', () => {
    expect(service.isOpen).toBe(false);
    const seen: boolean[] = [];
    service.open$.subscribe((v) => seen.push(v));
    expect(seen).toEqual([false]);
  });

  it('register() opens: isOpen is true and open$ emits true', () => {
    const seen: boolean[] = [];
    service.open$.subscribe((v) => seen.push(v));
    service.register(() => {});
    expect(service.isOpen).toBe(true);
    expect(seen).toEqual([false, true]);
  });

  it('close() runs the registered handler', () => {
    const spy = jasmine.createSpy('close');
    service.register(spy);
    service.close();
    expect(spy).toHaveBeenCalledTimes(1);
  });

  it('close() is a no-op when nothing is registered', () => {
    expect(() => service.close()).not.toThrow();
    expect(service.isOpen).toBe(false);
  });

  it('markClosed() clears the handler and closes: isOpen false, open$ emits false, close() a no-op', () => {
    const spy = jasmine.createSpy('close');
    service.register(spy);

    const seen: boolean[] = [];
    service.open$.subscribe((v) => seen.push(v));
    expect(seen).toEqual([true]); // BehaviorSubject replays the current (open) state

    service.markClosed();
    expect(service.isOpen).toBe(false);
    expect(seen).toEqual([true, false]);

    service.close(); // handler was cleared
    expect(spy).not.toHaveBeenCalled();
  });
});
