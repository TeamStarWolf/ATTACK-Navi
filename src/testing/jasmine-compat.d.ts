// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Ambient types for the Jasmine -> Vitest compatibility shim
// (src/testing/vitest-setup.ts), so specs still written against the Jasmine API
// type-check while running under Vitest. Removed, with the shim, once all specs
// are converted to native Vitest.
import 'vitest';

// Angular's zone.js Vitest patch (loaded by zone-vitest-patch.ts for its side
// effect of wrapping each test in a ProxyZone so fakeAsync works). No types ship
// for the plugin subpath.
declare module 'zone.js/plugins/vitest-patch';

declare module 'vitest' {
  interface Assertion<T = any> {
    toBeTrue(): void;
    toBeFalse(): void;
    toHaveBeenCalledOnceWith(...args: any[]): void;
    toHaveSize(size: number): void;
    toHaveBeenCalledBefore(other: any): void;
    /** Jasmine failure-context passthrough; returns the same assertion. */
    withContext(message: string): this;
  }
  interface AsymmetricMatchersContaining {
    toBeTrue(): void;
    toBeFalse(): void;
    toHaveBeenCalledOnceWith(...args: any[]): void;
    toHaveSize(size: number): void;
    toHaveBeenCalledBefore(other: any): void;
  }
}

declare global {
  // Jasmine-style global spyOn (shim stubs by default, like Jasmine).
  function spyOn<T>(object: T, method: keyof T & string): any;

  namespace jasmine {
    // Kept deliberately loose (`any`). A faithful typed reproduction of
    // @types/jasmine's Spy/SpyObj collides with vitest/globals' own mock types
    // (MockInstance) and with specs' private-member and multi-type-arg usages;
    // the few spots where a loose spy result loses lambda-param inference are
    // annotated inline in the specs instead (removed when those specs convert).
    type Spy<Fn extends (...args: any[]) => any = (...args: any[]) => any> = any;
    type SpyObj<T> = any;
    function createSpy(name?: string, originalFn?: (...args: any[]) => any): any;
    function createSpyObj<T = any>(
      baseName: string,
      methodNames: string[] | Record<string, any>,
      propertyNames?: string[] | Record<string, any>,
    ): any;
    function createSpyObj<T = any>(
      methodNames: string[] | Record<string, any>,
      propertyNames?: string[] | Record<string, any>,
    ): any;
    function objectContaining<T = any>(sample: Partial<T> | Record<string, any>): any;
    function arrayContaining<T = any>(sample: T[]): any;
    function stringMatching(expected: string | RegExp): any;
    function stringContaining(expected: string): any;
    function arrayWithExactContents<T = any>(sample: T[]): any;
    function any(aclass: any): any;
    function anything(): any;
    function isSpy(value: any): boolean;
    let DEFAULT_TIMEOUT_INTERVAL: number;
    function clock(): {
      install(): void;
      uninstall(): void;
      tick(ms: number): void;
      mockDate(date?: Date): void;
    };
  }
}

export {};
