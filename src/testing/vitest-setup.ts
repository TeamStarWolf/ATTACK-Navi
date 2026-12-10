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
import {
  equals as vitestDeepEquals,
  iterableEquality,
  typeEquality,
  arrayBufferEquality,
} from '@vitest/expect';

type AnyFn = (...args: any[]) => any;

// Jasmine 5.6.0 deep equality is stricter than Vitest's default `toEqual`/
// `this.equals` on two axes the specs depend on: a key whose value is undefined
// is significant (`{a: undefined, b: 2}` does NOT equal `{b: 2}`) and object
// TYPE is significant (a class instance does NOT equal a plain object with the
// same fields). So every equality-bearing matcher in the shim compares with
// `strictCheck` on (which covers undefined-valued keys) plus these custom
// testers:
//   - `typeEquality` — object type, which `toStrictEqual` enforces this way and
//     `strictCheck` alone does not.
//   - a Set/Map tester (below) — `iterableEquality` recurses into Set members
//     and Map entries WITHOUT the strict flag, so without this a member/entry
//     that differs only by an undefined-valued key would be called equal.
//   - `arrayBufferEquality` — two ArrayBuffers with different bytes compare
//     equal without it.
//   - `iterableEquality` — other iterables (Vitest's own toEqual uses it too).
// `sparseArrayEquality` is deliberately NOT added.
//   - Inside a matcher: `this.equals(a, b, strictTesters(this), true)`.
//   - Outside one (jasmine.objectContaining/arrayContaining/
//     arrayWithExactContents): the module-level `strictEquals`, same testers;
//     it still honours nested asymmetric matchers (jasmine.any, etc.) natively.
//
// Measured case by case against jasmine-core 5.6.0 (its MatchersUtil, from the
// base lockfile): on every case in the shim spec (vitest-setup.spec.ts) this
// matches Jasmine's equal/not-equal result, with no case looser and no known
// limit outstanding. It is STRICTER than Jasmine — the safe direction — on these,
// which are pinned (not loosened) with their own must-fail cases:
//   - array sparseness: a hole ([1, , 3]) is NOT equal to an explicit undefined
//     ([1, undefined, 3]); Jasmine treats them equal.
//   - a null-prototype object is NOT equal to a plain object with the same keys.
//   - a boxed `new Number(5)`/`new String('x')` is NOT equal to its primitive.
//   - an Error is NOT equal to a different Error subclass (e.g. TypeError) with
//     the same message (a same-class Error with the same message IS equal).
//   - two Maps whose keys differ but whose values are all `undefined`
//     (Map{'a' => undefined} vs Map{'b' => undefined}) are NOT equal; Jasmine
//     reads a missing key's value as `undefined` and so matches it against the
//     present `undefined`, calling them equal.
// No existing spec hits any of these (verified), and the next spec written gets
// the stricter, safer behaviour. (No claim is made about cases nobody ran.)
const STRICT = true;
// Assigned just below; `strictEquals`/`setMapStrictTester` only read it at
// matcher runtime, after this module has finished loading.
let JASMINE_TESTERS: any[];
function strictEquals(a: unknown, b: unknown): boolean {
  return vitestDeepEquals(a, b, JASMINE_TESTERS, STRICT);
}
function isAsymmetric(x: unknown): x is { asymmetricMatch: (v: unknown) => boolean } {
  return x != null && typeof (x as any).asymmetricMatch === 'function';
}
// Jasmine 5.6.0 matches Map keys by IDENTITY — two distinct but deep-equal
// object keys are NOT equal (measured) — while still honouring an asymmetric
// matcher used AS a key. (Map VALUES are deep-compared, below.)
function mapKeyMatches(ka: unknown, kb: unknown): boolean {
  if (isAsymmetric(ka)) return ka.asymmetricMatch(kb);
  if (isAsymmetric(kb)) return kb.asymmetricMatch(ka);
  // identity, with NaN treated as matching NaN (Map key SameValueZero).
  return ka === kb || (ka !== ka && kb !== kb);
}
// Set and Map compared order-insensitively (matching Jasmine 5.6.0, measured).
// Set members and Map VALUES compare by the strict equals so an undefined-valued
// key inside is significant; Map KEYS match by identity (+ asymmetric matchers)
// as Jasmine does. A Set/Map subclass is not equal to the base type (constructor
// significant, matching Jasmine). Returns undefined for anything else, deferring
// to the remaining testers.
function setMapStrictTester(a: unknown, b: unknown): boolean | undefined {
  if (a instanceof Set && b instanceof Set) {
    if (a.constructor !== b.constructor || a.size !== b.size) return false;
    const remaining = [...b];
    for (const x of a) {
      const i = remaining.findIndex((y) => strictEquals(x, y));
      if (i === -1) return false;
      remaining.splice(i, 1);
    }
    return true;
  }
  if (a instanceof Map && b instanceof Map) {
    if (a.constructor !== b.constructor || a.size !== b.size) return false;
    const remaining = [...b.entries()];
    for (const [k, v] of a.entries()) {
      const i = remaining.findIndex(([k2, v2]) => mapKeyMatches(k, k2) && strictEquals(v, v2));
      if (i === -1) return false;
      remaining.splice(i, 1);
    }
    return true;
  }
  return undefined;
}
// Jasmine compares Dates by time value; two invalid Dates (NaN) are NOT equal
// (measured), whereas Vitest's equals calls them equal.
function dateTester(a: unknown, b: unknown): boolean | undefined {
  if (a instanceof Date && b instanceof Date) return a.getTime() === b.getTime();
  return undefined;
}
JASMINE_TESTERS = [setMapStrictTester, dateTester, arrayBufferEquality, iterableEquality, typeEquality];
function strictTesters(self: { customTesters?: any[] }): any[] {
  return [...(self.customTesters ?? []), ...JASMINE_TESTERS];
}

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
  // Jasmine's toEqual distinguishes undefined-valued keys and object types;
  // Vitest's default toEqual ignores both. Route the ~1,400 toEqual assertions
  // through the strict tester so they keep Jasmine 5.6.0 pass/fail. (See the
  // STRICT note above.)
  toEqual(received: unknown, expected: unknown) {
    const pass = this.equals(received, expected, strictTesters(this), STRICT);
    return {
      pass,
      message: () =>
        `expected ${this.utils.printReceived(received)} to${this.isNot ? ' not' : ''} deeply equal ` +
        this.utils.printExpected(expected),
    };
  },
  // Jasmine's toHaveBeenCalledWith (58 calls) uses Jasmine deep equality over
  // the call args, honouring asymmetric matchers; Vitest's built-in uses the
  // loose tester. Override so an argument object with an undefined-valued key or
  // a distinct type is told apart, as Jasmine does.
  toHaveBeenCalledWith(received: any, ...expected: unknown[]) {
    const calls: unknown[][] = received?.mock?.calls ?? [];
    const pass = calls.some((c) => this.equals(c, expected, strictTesters(this), STRICT));
    return {
      pass,
      message: () =>
        `expected spy to have been called with ${this.utils.printExpected(expected)}; ` +
        (calls.length ? `calls: ${this.utils.printReceived(calls)}` : 'it was never called'),
    };
  },
  // Jasmine 5.6.0 `toThrowError(string)` requires the WHOLE message to equal the
  // string — a substring fails (measured). Vitest's `toThrow(string)` is a
  // substring match, so without this the 3 full-string specs in
  // layers.service.spec.ts would silently accept a shorter message. A RegExp
  // tests the message, an Error subclass matches by instanceof, and no argument
  // matches any throw — covering the 3 regex specs too. (toThrow is left as
  // Vitest's built-in: no production spec passes it a string, and the only
  // rejects.toThrow is in this shim's own spec.)
  toThrowError(received: unknown, expected?: unknown) {
    if (typeof received !== 'function') {
      return {
        pass: false,
        message: () => `expected a function that throws, got ${this.utils.printReceived(received)}`,
      };
    }
    let threw = false;
    let error: unknown;
    try {
      (received as () => unknown)();
    } catch (e) {
      threw = true;
      error = e;
    }
    if (!threw) {
      return { pass: false, message: () => `expected the function to throw` };
    }
    const msg = error instanceof Error ? error.message : String(error);
    let pass: boolean;
    if (expected === undefined) pass = true;
    else if (typeof expected === 'string') pass = msg === expected; // Jasmine: whole-message match
    else if (expected instanceof RegExp) pass = expected.test(msg);
    else if (typeof expected === 'function') pass = error instanceof (expected as AnyFn);
    else pass = this.equals(error, expected, strictTesters(this), STRICT);
    return {
      pass,
      message: () =>
        `expected the thrown message ${this.utils.printReceived(msg)} to${this.isNot ? ' not' : ''} match ` +
        this.utils.printExpected(expected),
    };
  },
  toHaveBeenCalledOnceWith(received: any, ...expected: unknown[]) {
    const calls: unknown[][] = received?.mock?.calls ?? [];
    const pass = calls.length === 1 && this.equals(calls[0], expected, strictTesters(this), STRICT);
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
        : this.equals(candidate, expected, strictTesters(this), STRICT);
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
    // Jasmine 5.6.0: both must have been called, and received's LATEST call
    // precedes other's FIRST call — i.e. no interleaving (jasmine.js, toHave-
    // BeenCalledBefore: `latest1stSpyCall < first2ndSpyCall`). Comparing first
    // call to first call would pass an interleaved `a(); b(); a();`, weakening
    // the ordering assertions in technique-page.component.spec.ts.
    const pass = a.length > 0 && b.length > 0 && Math.max(...a) < Math.min(...b);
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
let clockInstalled = false;
let defaultTimeoutInterval = 5000;
(globalThis as any).jasmine = {
  createSpy,
  createSpyObj,
  // Jasmine's objectContaining requires each sample key to be PRESENT in the
  // actual object and its value to be Jasmine-equal; Vitest's built-in treats a
  // sample value of `undefined` as matching an absent key (`objectContaining({a:
  // undefined})` matches `{}`) and compares values with the loose tester. This
  // version requires the key to be present and compares strictly, while still
  // honouring nested asymmetric matchers (jasmine.any, etc.), which the
  // module-level `equals` folds in natively.
  objectContaining: (o: Record<string, unknown>) => ({
    asymmetricMatch: (actual: unknown) =>
      actual != null &&
      typeof actual === 'object' &&
      Object.keys(o).every(
        (k) => k in (actual as object) && strictEquals(o[k], (actual as Record<string, unknown>)[k]),
      ),
    toString: () => 'ObjectContaining',
    toAsymmetricMatcher: () => `ObjectContaining ${JSON.stringify(o)}`,
  }),
  // Jasmine's arrayContaining matches when the actual array holds each sample
  // element (by Jasmine deep equality, honouring nested matchers); Vitest's
  // built-in compares with the loose tester. Use the strict equals so an
  // element differing only by an undefined-valued key or object type is told
  // apart, as Jasmine does.
  arrayContaining: (sample: unknown[]) => ({
    asymmetricMatch: (actual: unknown) =>
      Array.isArray(actual) && sample.every((s) => actual.some((a) => strictEquals(s, a))),
    toString: () => 'ArrayContaining',
    toAsymmetricMatcher: () => `ArrayContaining ${JSON.stringify(sample)}`,
  }),
  stringMatching: (s: string | RegExp) => expect.stringMatching(s),
  stringContaining: (s: string) => expect.stringContaining(s),
  any: (ctor: unknown) => expect.any(ctor),
  anything: () => expect.anything(),
  isSpy: (value: unknown) => vi.isMockFunction(value),
  // Matches an array holding EXACTLY the sample's elements, in any order,
  // compared by the strict equals (so object type and undefined-valued keys are
  // significant, as in Jasmine).
  arrayWithExactContents: (sample: unknown[]) => ({
    asymmetricMatch: (other: unknown) => {
      if (!Array.isArray(other) || other.length !== sample.length) return false;
      const remaining = [...other];
      for (const s of sample) {
        const i = remaining.findIndex((o) => strictEquals(o, s));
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
