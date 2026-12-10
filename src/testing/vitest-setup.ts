// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Jasmine -> Vitest compatibility shim.
//
// The unit suite was written for Karma + Jasmine. The runner is now Vitest
// (angular.json `test` target, @angular/build:unit-test). This setup file lets
// every existing spec run UNCHANGED under Vitest by providing the Jasmine APIs
// the specs use, mapped onto Vitest primitives with identical pass/fail
// semantics. As specs are converted to native Vitest in later stages, the
// corresponding shim entries (and finally this file) are removed.
//
// Semantics preserved exactly:
//  - `.toBeTrue()`/`.toBeFalse()` are strict `=== true` / `=== false`.
//  - `.withContext(msg)` only ever changed a FAILURE MESSAGE in Jasmine, never
//    pass/fail, so it is an identity passthrough here (the custom message is
//    dropped until a spec is converted to `expect(x, msg)`).
//  - Jasmine `spyOn` DEFAULTS TO A STUB (returns undefined, no call-through);
//    `vi.spyOn` defaults to call-through, so the shim stubs by default and
//    `.and.callThrough()` restores the captured original (called with the
//    caller's `this`, so prototype spies reach the instance).
//  - Jasmine removes every `spyOn` spy at the end of the spec that installed it.
//    The runner here is UNISOLATED, so the shim restores each spyOn spy in a
//    global afterEach. `createSpy`/`createSpyObj` doubles are left alone (like
//    Jasmine they keep their return values and history until reconfigured).
//  - A second `spyOn` of the same member THROWS, as Jasmine does.
import { afterEach, expect, vi } from 'vitest';

type AnyFn = (...args: any[]) => any;

// --- Custom matchers ------------------------------------------------------
expect.extend({
  toBeTrue(received: unknown) {
    return {
      pass: received === true,
      message: () => `expected ${this.utils.printReceived(received)} to be true`,
    };
  },
  toBeFalse(received: unknown) {
    return {
      pass: received === false,
      message: () => `expected ${this.utils.printReceived(received)} to be false`,
    };
  },
  toHaveBeenCalledOnceWith(received: any, ...expected: unknown[]) {
    const calls: unknown[][] = received?.mock?.calls ?? [];
    const pass = calls.length === 1 && this.equals(calls[0], expected);
    return {
      pass,
      message: () =>
        `expected spy to have been called exactly once with ${this.utils.printExpected(expected)}; ` +
        `it was called ${calls.length} time(s)` +
        (calls.length ? ` with ${this.utils.printReceived(calls)}` : ''),
    };
  },
  // Jasmine's toContain does deep equality and honours asymmetric matchers for
  // array/iterable membership (and substring for strings); Vitest's built-in
  // toContain is strict `===` for collections. Override to match Jasmine so
  // specs like `expect(arr).toContain(jasmine.objectContaining({...}))` work.
  // Vitest's built-in `toContain` is strict `===` for collections and
  // substring for strings; Jasmine's does deep-equality and honours asymmetric
  // matchers for any iterable/array-like. This mirrors Jasmine 5.6.0
  // MatchersUtil.prototype.contains (jasmine-core jasmine.js:4829) BRANCH BY
  // BRANCH so the ~1,000 `toContain`/`.not.toContain` assertions keep their
  // Jasmine meaning. Differences from Jasmine, and why:
  //  - Membership uses `expected.asymmetricMatch(candidate)` when `expected` is
  //    an asymmetric matcher, else `this.equals` (Vitest's deep tester).
  //    Jasmine calls `this.equals`, whose own MatchersUtil folds asymmetric
  //    matchers in; Vitest's `this.equals` does not reliably invoke
  //    `asymmetricMatch` on the needle, so the shim dispatches explicitly. Same
  //    truth value, honouring objectContaining/any/etc. exactly as Jasmine.
  //  - String is detected with `instanceof String` as well as `typeof`, matching
  //    Jasmine's isString_, so a String object goes to the indexOf branch, not
  //    the iterable branch.
  // Everything else (falsy haystack, Set `.has` fast path then fall-through,
  // iterable-but-not-string, indexOf, numeric-length array-like) is 1:1.
  toContain(received: any, expected: any) {
    const matchOne = (candidate: unknown) =>
      expected && typeof (expected as { asymmetricMatch?: unknown }).asymmetricMatch === 'function'
        ? (expected as { asymmetricMatch: (o: unknown) => boolean }).asymmetricMatch(candidate)
        : this.equals(candidate, expected);
    const result = (pass: boolean) => ({
      pass,
      message: () =>
        `expected ${this.utils.printReceived(received)} to contain ${this.utils.printExpected(expected)}`,
    });

    if (!received) return result(false); // falsy haystack
    if (received instanceof Set && received.has(expected)) return result(true); // Set fast path, else fall through

    const isString = typeof received === 'string' || received instanceof String;
    if (typeof received[Symbol.iterator] === 'function' && !isString) {
      // Arrays, Sets, DOMTokenList, NodeList, …
      for (const candidate of received as Iterable<unknown>) {
        if (matchOne(candidate)) return result(true);
      }
      return result(false);
    }
    if (typeof received.indexOf === 'function') {
      // Mainly strings
      return result(received.indexOf(expected) >= 0);
    }
    if (typeof received.length === 'number') {
      // Array-like but not iterable
      for (let i = 0; i < received.length; i++) {
        if (matchOne(received[i])) return result(true);
      }
    }
    return result(false);
  },
  toHaveSize(received: any, size: number) {
    const actual = received?.length ?? received?.size;
    return {
      pass: actual === size,
      message: () =>
        `expected ${this.utils.printReceived(received)} to have size ${this.utils.printExpected(size)}, ` +
        `but its size was ${this.utils.printReceived(actual)}`,
    };
  },
  toHaveBeenCalledBefore(received: any, other: any) {
    const a: number[] = received?.mock?.invocationCallOrder ?? [];
    const b: number[] = other?.mock?.invocationCallOrder ?? [];
    // Jasmine: both must have been called, and received's FIRST call precedes
    // other's first call.
    const pass = a.length > 0 && b.length > 0 && Math.min(...a) < Math.min(...b);
    return {
      pass,
      message: () => `expected the first spy to have been called before the second spy`,
    };
  },
});

// --- .withContext(msg) identity passthrough -------------------------------
// Added to the assertion prototype so `expect(x).withContext(m).toBe(y)` and
// `expect(x).withContext(m).not.toBe(y)` run the terminal matcher on the same
// assertion, i.e. identical semantics.
const assertionProto = Object.getPrototypeOf(expect(null));
if (assertionProto && !('withContext' in assertionProto)) {
  Object.defineProperty(assertionProto, 'withContext', {
    configurable: true,
    writable: true,
    value(this: unknown) {
      return this;
    },
  });
}

// --- Spy helpers ----------------------------------------------------------
function attachJasmineSpyApi(spy: any, original?: AnyFn): any {
  spy.and = {
    returnValue: (v: unknown) => (spy.mockImplementation(() => v), spy),
    returnValues: (...vs: unknown[]) => {
      let i = 0;
      spy.mockImplementation(() => vs[i++]);
      return spy;
    },
    callFake: (fn: AnyFn) => (spy.mockImplementation(fn), spy),
    callThrough: () => {
      // Call the captured original with the CALLER's `this` (the original is
      // kept unbound), so a prototype spy's call-through reaches the instance,
      // not the prototype — otherwise native methods raise "Illegal invocation".
      if (original) {
        spy.mockImplementation(function (this: unknown, ...a: any[]) {
          return original.apply(this, a);
        });
      }
      return spy;
    },
    stub: () => (spy.mockImplementation(() => undefined), spy),
    throwError: (e: unknown) =>
      (spy.mockImplementation(() => {
        throw typeof e === 'string' ? new Error(e) : e;
      }),
      spy),
    resolveTo: (v?: unknown) => (spy.mockImplementation(() => Promise.resolve(v)), spy),
    rejectWith: (e?: unknown) => (spy.mockImplementation(() => Promise.reject(e)), spy),
  };
  spy.calls = {
    count: () => spy.mock.calls.length,
    any: () => spy.mock.calls.length > 0,
    reset: () => spy.mockClear(),
    argsFor: (i: number) => spy.mock.calls[i],
    allArgs: () => spy.mock.calls,
    all: () => spy.mock.calls.map((args: unknown[]) => ({ args })),
    first: () => ({ args: spy.mock.calls[0] }),
    mostRecent: () => ({
      args: spy.mock.calls[spy.mock.calls.length - 1],
      returnValue: spy.mock.results[spy.mock.results.length - 1]?.value,
    }),
  };
  return spy;
}

// Spies that `spyOn` installed on real objects during the current test. Jasmine
// removes every spyOn spy at the end of the spec that installed it; the
// @angular/build Vitest runner runs spec files UNISOLATED (to match Karma), so
// without an explicit teardown a spy on a global (URL, document, Storage, …)
// survives into later tests and files and corrupts them. Restored in the global
// afterEach below. (`createSpy`/`createSpyObj` are vi.fn() doubles with no
// original to restore; like Jasmine they keep their configured return values and
// call history until a spec reconfigures them, so they are NOT torn down here.)
const installedSpies: Array<() => void> = [];

(globalThis as any).spyOn = (obj: any, method: string) => {
  const existing = obj?.[method];
  if (vi.isMockFunction(existing)) {
    // Jasmine throws on a second spyOn of the same member. Matching that keeps
    // the behaviour explicit and makes a leaked spy a loud error, never a
    // call-through that recurses into itself.
    throw new Error(`${String(method)} has already been spied upon`);
  }
  // Capture the original UNBOUND so call-through can apply the caller's `this`.
  const original: AnyFn | undefined = typeof existing === 'function' ? existing : undefined;
  const spy = vi.spyOn(obj, method as any);
  spy.mockImplementation(() => undefined); // Jasmine default: stub, no call-through
  installedSpies.push(() => spy.mockRestore());
  return attachJasmineSpyApi(spy, original);
};

// Jasmine-equivalent per-spec spy teardown (no spyOn lives in a beforeAll here,
// so restoring after every test is safe). Restore newest-first.
afterEach(() => {
  while (installedSpies.length) installedSpies.pop()!();
});

const createSpy = (_name?: string, fn?: AnyFn) => attachJasmineSpyApi(vi.fn(fn));

const createSpyObj = (
  baseName: string | string[] | Record<string, unknown>,
  methods?: string[] | Record<string, unknown>,
  properties?: string[] | Record<string, unknown>,
) => {
  // Jasmine overloads: createSpyObj(baseName, methods, properties?) or, with the
  // base name omitted, createSpyObj(methods, properties?). Resolve which arg is
  // the method spec and which is the (data-only) property spec.
  let methodSpec: string[] | Record<string, unknown> | undefined;
  let propSpec: string[] | Record<string, unknown> | undefined;
  if (typeof baseName === 'string') {
    methodSpec = methods;
    propSpec = properties;
  } else {
    methodSpec = baseName;
    propSpec = methods;
  }

  let names: string[] = [];
  let returns: Record<string, unknown> = {};
  if (methodSpec) {
    if (Array.isArray(methodSpec)) names = methodSpec;
    else {
      names = Object.keys(methodSpec);
      returns = methodSpec;
    }
  }
  const obj: Record<string, any> = {};
  for (const n of names) {
    const s = attachJasmineSpyApi(vi.fn());
    if (n in returns) s.mockImplementation(() => returns[n]);
    obj[n] = s;
  }
  // The property spec is plain DATA properties, not spies — assigned as given
  // values (undefined for an array of names).
  if (propSpec) {
    if (Array.isArray(propSpec)) for (const p of propSpec) obj[p] = undefined;
    else for (const [k, v] of Object.entries(propSpec)) obj[k] = v;
  }
  return obj;
};

// --- jasmine namespace (asymmetric matchers, clock) -----------------------
/** Order-insensitive deep equality, enough for arrayWithExactContents on test data. */
function deepEqual(a: unknown, b: unknown): boolean {
  if (a === b) return true;
  if (typeof a !== typeof b) return false;
  if (a && b && typeof a === 'object') {
    if (Array.isArray(a) || Array.isArray(b)) {
      if (!Array.isArray(a) || !Array.isArray(b) || a.length !== b.length) return false;
      return a.every((x, i) => deepEqual(x, (b as unknown[])[i]));
    }
    const ka = Object.keys(a as object);
    const kb = Object.keys(b as object);
    if (ka.length !== kb.length) return false;
    return ka.every((k) => deepEqual((a as any)[k], (b as any)[k]));
  }
  return false;
}

let clockInstalled = false;
let defaultTimeoutInterval = 5000;
(globalThis as any).jasmine = {
  createSpy,
  createSpyObj,
  objectContaining: (o: Record<string, unknown>) => expect.objectContaining(o),
  arrayContaining: (a: unknown[]) => expect.arrayContaining(a),
  stringMatching: (s: string | RegExp) => expect.stringMatching(s),
  stringContaining: (s: string) => expect.stringContaining(s),
  any: (ctor: unknown) => expect.any(ctor),
  anything: () => expect.anything(),
  isSpy: (value: unknown) => vi.isMockFunction(value),
  // Matches an array holding EXACTLY the sample's elements, in any order.
  arrayWithExactContents: (sample: unknown[]) => ({
    asymmetricMatch: (other: unknown) => {
      if (!Array.isArray(other) || other.length !== sample.length) return false;
      const remaining = [...other];
      for (const s of sample) {
        const i = remaining.findIndex((o) => deepEqual(o, s));
        if (i === -1) return false;
        remaining.splice(i, 1);
      }
      return true;
    },
    toString: () => `<jasmine.arrayWithExactContents(${JSON.stringify(sample)})>`,
    toAsymmetricMatcher: () => `ArrayWithExactContents ${JSON.stringify(sample)}`,
  }),
  clock: () => ({
    install: () => {
      if (!clockInstalled) {
        vi.useFakeTimers();
        clockInstalled = true;
      }
    },
    uninstall: () => {
      if (clockInstalled) {
        vi.useRealTimers();
        clockInstalled = false;
      }
    },
    tick: (ms: number) => vi.advanceTimersByTime(ms),
    mockDate: (d?: Date) => vi.setSystemTime(d ?? new Date()),
  }),
};
// Jasmine's per-test timeout knob. Specs read it and raise it for slow tests;
// wire the setter to Vitest so the raised timeout actually takes effect.
Object.defineProperty((globalThis as any).jasmine, 'DEFAULT_TIMEOUT_INTERVAL', {
  configurable: true,
  get: () => defaultTimeoutInterval,
  set: (v: number) => {
    defaultTimeoutInterval = v;
    vi.setConfig({ testTimeout: v });
  },
});
