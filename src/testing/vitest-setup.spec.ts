// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Tests for the Jasmine->Vitest compatibility shim (vitest-setup.ts). Every
// matcher and spy helper the shim supplies gets a case that MUST pass and a
// case that MUST fail, so the shim cannot silently hollow out the suite by
// making an assertion always-pass. Failing cases are asserted with
// `expect(fn).toThrow()`, which is itself native Vitest, not the shim.
//
// `withContext` is deliberately a no-op passthrough for now (it only ever
// changed a Jasmine failure MESSAGE, never pass/fail); its message is restored
// per spec as each is converted to `expect(x, msg)`. The cases below prove the
// passthrough still fails when the wrapped matcher fails.
import { it as vitestIt } from 'vitest';

describe('jasmine->vitest compat shim', () => {
  describe('toBeTrue / toBeFalse (strict)', () => {
    it('toBeTrue passes only for literal true', () => {
      expect(true).toBeTrue();
      expect(() => expect(false).toBeTrue()).toThrow();
      expect(() => expect(1 as unknown).toBeTrue()).toThrow(); // truthy, not === true
      expect(() => expect('true' as unknown).toBeTrue()).toThrow();
    });
    it('toBeFalse passes only for literal false', () => {
      expect(false).toBeFalse();
      expect(() => expect(true).toBeFalse()).toThrow();
      expect(() => expect(0 as unknown).toBeFalse()).toThrow(); // falsy, not === false
    });
  });

  describe('toHaveBeenCalledOnceWith', () => {
    it('passes for exactly one call with matching args; fails otherwise', () => {
      const once = jasmine.createSpy('once');
      once('a', 2);
      expect(once).toHaveBeenCalledOnceWith('a', 2);
      expect(() => expect(once).toHaveBeenCalledOnceWith('a', 3)).toThrow(); // wrong args
      once('a', 2);
      expect(() => expect(once).toHaveBeenCalledOnceWith('a', 2)).toThrow(); // called twice
      const never = jasmine.createSpy('never');
      expect(() => expect(never).toHaveBeenCalledOnceWith()).toThrow(); // never called
    });
  });

  describe('withContext passthrough', () => {
    it('keeps pass/fail of the wrapped matcher (message dropped)', () => {
      expect(1).withContext('ctx').toBe(1);
      expect(2).withContext('ctx').not.toBe(1);
      expect(() => expect(1).withContext('ctx').toBe(2)).toThrow();
      expect(() => expect(1).withContext('ctx').not.toBe(1)).toThrow();
    });
  });

  describe('spyOn (Jasmine semantics: stub by default)', () => {
    it('stubs by default (no call-through), returns undefined', () => {
      const obj = { greet: () => 'real' };
      const spy = spyOn(obj, 'greet');
      expect(obj.greet()).toBeUndefined();
      expect(spy).toHaveBeenCalled();
    });
    it('.and.returnValue / callFake / callThrough / stub / throwError', () => {
      const obj = { add: (a: number, b: number) => a + b };

      spyOn(obj, 'add').and.returnValue(99);
      expect(obj.add(1, 1)).toBe(99);

      const obj2 = { add: (a: number, b: number) => a + b };
      spyOn(obj2, 'add').and.callFake((a: number, b: number) => a * b);
      expect(obj2.add(3, 4)).toBe(12);

      const obj3 = { add: (a: number, b: number) => a + b };
      spyOn(obj3, 'add').and.callThrough();
      expect(obj3.add(3, 4)).toBe(7); // original behaviour

      const obj4 = { add: (a: number, b: number) => a + b };
      const s4 = spyOn(obj4, 'add').and.returnValue(1).and.stub();
      expect(obj4.add(1, 2)).toBeUndefined();
      expect(s4).toHaveBeenCalled();

      const obj5 = { boom: () => 'ok' };
      spyOn(obj5, 'boom').and.throwError('nope');
      expect(() => obj5.boom()).toThrowError('nope');
    });
    it('.and.resolveTo / rejectWith', async () => {
      const obj = { load: async () => 'real' };
      spyOn(obj, 'load').and.resolveTo('fake');
      await expect(obj.load()).resolves.toBe('fake');

      const obj2 = { load: async () => 'real' };
      spyOn(obj2, 'load').and.rejectWith(new Error('rej'));
      await expect(obj2.load()).rejects.toThrow('rej');
    });
  });

  describe('spy .calls API', () => {
    it('count / any / reset / argsFor / allArgs / all / first / mostRecent', () => {
      const spy = jasmine.createSpy('s');
      expect(spy.calls.any()).toBe(false);
      expect(spy.calls.count()).toBe(0);
      spy('a');
      spy('b', 'c');
      expect(spy.calls.any()).toBe(true);
      expect(spy.calls.count()).toBe(2);
      expect(spy.calls.argsFor(0)).toEqual(['a']);
      expect(spy.calls.allArgs()).toEqual([['a'], ['b', 'c']]);
      expect(spy.calls.first().args).toEqual(['a']);
      expect(spy.calls.mostRecent().args).toEqual(['b', 'c']);
      expect(spy.calls.all().map((c: { args: unknown[] }) => c.args)).toEqual([['a'], ['b', 'c']]);
      spy.calls.reset();
      expect(spy.calls.count()).toBe(0);
      expect(spy.calls.any()).toBe(false);
    });
  });

  describe('jasmine.createSpy / createSpyObj', () => {
    it('createSpy records calls and can return a value', () => {
      const fn = jasmine.createSpy('fn').and.returnValue(5);
      expect(fn(1, 2)).toBe(5);
      expect(fn).toHaveBeenCalledWith(1, 2);
      expect(() => expect(fn).toHaveBeenCalledWith(9)).toThrow();
    });
    it('createSpyObj (array form) builds named spies', () => {
      const svc = jasmine.createSpyObj('Svc', ['load', 'save']);
      svc.load.and.returnValue('L');
      expect(svc.load()).toBe('L');
      expect(svc.save()).toBeUndefined();
      expect(svc.save).toHaveBeenCalled();
    });
    it('createSpyObj (object form) seeds return values', () => {
      const svc = jasmine.createSpyObj('Svc', { load: 'L', save: 2 });
      expect(svc.load()).toBe('L');
      expect(svc.save()).toBe(2);
    });
  });

  describe('jasmine asymmetric matchers', () => {
    it('objectContaining passes on a superset, fails otherwise', () => {
      expect({ a: 1, b: 2 }).toEqual(jasmine.objectContaining({ a: 1 }));
      expect(() => expect({ a: 1 }).toEqual(jasmine.objectContaining({ a: 2 }))).toThrow();
    });
    it('arrayContaining passes on a superset, fails otherwise', () => {
      expect([1, 2, 3]).toEqual(jasmine.arrayContaining([1, 2]));
      expect(() => expect([1]).toEqual(jasmine.arrayContaining([9]))).toThrow();
    });
    it('stringMatching passes on a match, fails otherwise', () => {
      expect('hello world').toEqual(jasmine.stringMatching(/world/));
      expect(() => expect('hello').toEqual(jasmine.stringMatching(/world/))).toThrow();
    });
    it('any / anything', () => {
      expect(5).toEqual(jasmine.any(Number));
      expect(() => expect('x').toEqual(jasmine.any(Number))).toThrow();
      expect(5).toEqual(jasmine.anything());
      expect(() => expect(null).toEqual(jasmine.anything())).toThrow();
    });
  });

  // toContain is overridden to mirror Jasmine's deep/asymmetric `contains`.
  // A wrong `pass` would silently let `.not.toContain` always succeed across
  // ~1,000 assertions, so every shape gets a passing case, a `.not` case, and
  // failing counterparts for both.
  describe('toContain (Jasmine contains parity)', () => {
    it('array with a deep-equal object (not reference-equal)', () => {
      const arr = [{ id: 1 }, { id: 2 }];
      expect(arr).toContain({ id: 1 });
      expect(arr).not.toContain({ id: 3 });
      expect(() => expect(arr).toContain({ id: 3 })).toThrow();
      expect(() => expect(arr).not.toContain({ id: 1 })).toThrow();
    });
    it('asymmetric matcher (objectContaining)', () => {
      const arr = [{ a: 1, b: 2 }, { a: 9 }];
      expect(arr).toContain(jasmine.objectContaining({ a: 1 }));
      expect(arr).not.toContain(jasmine.objectContaining({ a: 5 }));
      expect(() => expect(arr).toContain(jasmine.objectContaining({ a: 5 }))).toThrow();
      expect(() => expect(arr).not.toContain(jasmine.objectContaining({ a: 1 }))).toThrow();
    });
    it('string substring', () => {
      expect('hello world').toContain('o w');
      expect('hello world').not.toContain('xyz');
      expect(() => expect('hello world').toContain('xyz')).toThrow();
      expect(() => expect('hello world').not.toContain('o w')).toThrow();
    });
    it('Set membership (deep-equal element, falls through .has)', () => {
      const set = new Set([{ k: 1 }]);
      expect(set).toContain({ k: 1 });
      expect(set).not.toContain({ k: 2 });
      expect(() => expect(set).toContain({ k: 2 })).toThrow();
      expect(() => expect(set).not.toContain({ k: 1 })).toThrow();
    });
    it('DOMTokenList (element.classList)', () => {
      const el = document.createElement('div');
      el.classList.add('alpha', 'beta');
      expect(el.classList).toContain('alpha');
      expect(el.classList).not.toContain('gamma');
      expect(() => expect(el.classList).toContain('gamma')).toThrow();
      expect(() => expect(el.classList).not.toContain('alpha')).toThrow();
    });
    it('falsy receiver contains nothing', () => {
      expect(null as unknown as unknown[]).not.toContain('x');
      expect(undefined as unknown as unknown[]).not.toContain('x');
      expect(() => expect(null as unknown as unknown[]).toContain('x')).toThrow();
      expect(() => expect(undefined as unknown as unknown[]).not.toContain('x')).not.toThrow();
    });
  });

  describe('jasmine.clock', () => {
    it('install / tick / uninstall advances fake timers', () => {
      jasmine.clock().install();
      try {
        let fired = false;
        setTimeout(() => (fired = true), 1000);
        expect(fired).toBe(false);
        jasmine.clock().tick(1001);
        expect(fired).toBe(true);
      } finally {
        jasmine.clock().uninstall();
      }
    });
    it('mockDate pins the current time', () => {
      jasmine.clock().install();
      try {
        jasmine.clock().mockDate(new Date('2020-01-02T03:04:05Z'));
        expect(new Date().toISOString()).toBe('2020-01-02T03:04:05.000Z');
      } finally {
        jasmine.clock().uninstall();
      }
    });
  });

  // The runner is UNISOLATED (Karma-like), so a spy that outlives its test
  // corrupts later tests. These cases prove the shim's Jasmine-equivalent
  // teardown and spy semantics; each would fail if the behaviour regressed.
  describe('spyOn teardown and semantics', () => {
    const host = { greet: () => 'real' };

    it('installs a stub spy on a shared object', () => {
      spyOn(host, 'greet');
      expect(jasmine.isSpy(host.greet)).toBe(true);
      expect(host.greet()).toBeUndefined(); // Jasmine default: stub
    });

    it('the previous test\'s spy was restored before this test', () => {
      // Fails if teardown leaked the spy from the test above.
      expect(jasmine.isSpy(host.greet)).toBe(false);
      expect(host.greet()).toBe('real');
    });

    it('call-through on a prototype spy keeps the caller\'s this', () => {
      const proto = {
        who(this: { name: string }) {
          return this.name;
        },
      };
      const inst = Object.create(proto) as { name: string; who(): string };
      inst.name = 'inst';
      spyOn(proto, 'who').and.callThrough();
      // 'inst', not undefined (which is what binding the original to the
      // prototype would give) and no "Illegal invocation".
      expect(inst.who()).toBe('inst');
    });

    it('a second spyOn of the same member throws (Jasmine parity)', () => {
      const o = { m() {}, n() {} };
      spyOn(o, 'm');
      expect(() => spyOn(o, 'm')).toThrow(/already been spied/);
      expect(() => spyOn(o, 'n')).not.toThrow(); // a different member is fine
    });

    // createSpy doubles are NOT torn down, so a describe-scope spy keeps its
    // configured return value across tests (as in Jasmine).
    const shared = jasmine.createSpy('shared').and.returnValue(7);
    it('a describe-scope createSpy returns its configured value (first test)', () => {
      expect(shared()).toBe(7);
    });
    it('the same createSpy still returns its configured value (second test)', () => {
      // Fails if teardown wrongly reset vi.fn() doubles.
      expect(shared()).toBe(7);
    });
  });

  // --- Equality strictness (Jasmine 5.6.0 parity) -----------------------
  // Jasmine's deep equality is stricter than Vitest's default on two axes the
  // specs rely on: undefined-valued keys are significant, and object types are
  // significant. Each matcher that compares deeply must tell those apart; the
  // must-fail side proves the matcher is not silently loose.
  class Point {
    constructor(public x = 1) {}
  }

  describe('toEqual (strict: undefined keys + object type)', () => {
    it('equal objects match; a self-equal class instance matches', () => {
      expect({ a: 1, b: 2 }).toEqual({ a: 1, b: 2 });
      expect(new Point(3)).toEqual(new Point(3));
    });
    it('a key present with value undefined is NOT equal to the key absent', () => {
      // Vitest's default toEqual would call these equal; Jasmine (and the shim)
      // do not.
      expect(() => expect({ a: undefined, b: 2 }).toEqual({ b: 2 })).toThrow();
    });
    it('a class instance is NOT equal to a plain object with the same fields', () => {
      expect(() => expect(new Point(1)).toEqual({ x: 1 })).toThrow();
    });
  });

  describe('toContain (strict deep membership)', () => {
    it('contains a deeply-equal element', () => {
      expect([{ a: 1 }, { a: 2 }]).toContain(jasmine.objectContaining({ a: 2 }));
    });
    it('a member differing only by an undefined-valued key is NOT contained', () => {
      expect(() => expect([{ b: 2 }]).toContain({ a: undefined, b: 2 })).toThrow();
    });
  });

  describe('toHaveBeenCalledWith / toHaveBeenCalledOnceWith (strict args)', () => {
    it('matches call args by deep equality', () => {
      const spy = jasmine.createSpy('s');
      spy({ a: 1 });
      expect(spy).toHaveBeenCalledWith({ a: 1 });
      expect(spy).toHaveBeenCalledOnceWith({ a: 1 });
    });
    it('args differing only by an undefined-valued key do NOT match', () => {
      const spy = jasmine.createSpy('s');
      spy({ b: 2 });
      expect(() => expect(spy).toHaveBeenCalledWith({ a: undefined, b: 2 })).toThrow();
      expect(() => expect(spy).toHaveBeenCalledOnceWith({ a: undefined, b: 2 })).toThrow();
    });
  });

  describe('jasmine.objectContaining (strict, key-present)', () => {
    it('matches when every sample key is present and strictly equal, folding nested matchers', () => {
      expect(jasmine.objectContaining({ a: 1 }).asymmetricMatch({ a: 1, b: 2 })).toBe(true);
      expect(jasmine.objectContaining({ a: jasmine.any(Number) }).asymmetricMatch({ a: 5 })).toBe(true);
    });
    it('a sample key with value undefined requires the key to be PRESENT', () => {
      // Vitest's built-in objectContaining({a: undefined}) matches {b: 2}; this
      // one does not.
      expect(jasmine.objectContaining({ a: undefined }).asymmetricMatch({ b: 2 })).toBe(false);
    });
    it('compares sample values by object type', () => {
      expect(jasmine.objectContaining({ p: { x: 1 } }).asymmetricMatch({ p: new Point(1) })).toBe(false);
    });
  });

  describe('toThrowError (Jasmine whole-message match)', () => {
    it('a string argument matches the WHOLE message, and RegExp tests it', () => {
      expect(() => {
        throw new Error('Invalid JSON');
      }).toThrowError('Invalid JSON');
      expect(() => {
        throw new Error('no group with id or attackId');
      }).toThrowError(/attackId/);
    });
    it('a string that is only a SUBSTRING of the message does NOT match', () => {
      // Vitest's toThrow('Invalid') would pass on 'Invalid JSON payload';
      // Jasmine's toThrowError (and the shim) require the whole message.
      expect(() =>
        expect(() => {
          throw new Error('Invalid JSON payload');
        }).toThrowError('Invalid JSON'),
      ).toThrow();
    });
    it('a function that does not throw fails toThrowError', () => {
      expect(() => expect(() => undefined).toThrowError('x')).toThrow();
    });
  });

  // --- Equality: collections, buffers, and the stricter-than-Jasmine pins ---
  describe('toEqual — Set / Map (strict members, order-insensitive)', () => {
    it('Sets and Maps match regardless of insertion order', () => {
      expect(new Set(['a', 'b'])).toEqual(new Set(['b', 'a']));
      expect(new Map([[1, 'a'], [2, 'b']])).toEqual(new Map([[2, 'b'], [1, 'a']]));
    });
    it('a Set member differing only by an undefined-valued key is NOT equal', () => {
      // iterableEquality recurses without the strict flag; the Set/Map tester
      // restores it.
      expect(() => expect(new Set([{ a: undefined, b: 1 }])).toEqual(new Set([{ b: 1 }]))).toThrow();
    });
    it('a Map value differing only by an undefined-valued key is NOT equal', () => {
      expect(() => expect(new Map([[1, { a: undefined }]])).toEqual(new Map([[1, {}]]))).toThrow();
    });
  });

  describe('toEqual — ArrayBuffer', () => {
    it('equal bytes match; different bytes do not', () => {
      expect(new Uint8Array([1, 2, 3]).buffer).toEqual(new Uint8Array([1, 2, 3]).buffer);
      expect(() =>
        expect(new Uint8Array([1, 2, 3]).buffer).toEqual(new Uint8Array([1, 2, 4]).buffer),
      ).toThrow();
    });
  });

  describe('jasmine.arrayContaining / arrayWithExactContents (strict)', () => {
    it('arrayContaining matches a deeply-equal element and folds nested matchers', () => {
      expect([{ a: 1 }, { a: 2 }]).toEqual(jasmine.arrayContaining([{ a: 2 }]));
      expect([5, 6]).toEqual(jasmine.arrayContaining([jasmine.any(Number)]));
    });
    it('arrayContaining does NOT match on an undefined-valued-key or type difference', () => {
      expect(jasmine.arrayContaining([{ a: undefined, b: 2 }]).asymmetricMatch([{ b: 2 }])).toBe(false);
      expect(jasmine.arrayContaining([new Point(1)]).asymmetricMatch([{ x: 1 }])).toBe(false);
    });
    it('arrayWithExactContents compares by object type', () => {
      expect(jasmine.arrayWithExactContents([{ x: 1 }]).asymmetricMatch([new Point(1)])).toBe(false);
      expect(jasmine.arrayWithExactContents([{ x: 1 }]).asymmetricMatch([{ x: 1 }])).toBe(true);
    });
  });

  describe('object type under toContain and toHaveBeenCalledWith', () => {
    it('toContain tells a class instance from a plain object', () => {
      expect(() => expect([{ x: 1 }]).toContain(new Point(1))).toThrow();
    });
    it('toHaveBeenCalledWith tells a class instance from a plain object', () => {
      const spy = jasmine.createSpy('s');
      spy({ x: 1 });
      expect(() => expect(spy).toHaveBeenCalledWith(new Point(1))).toThrow();
    });
  });

  describe('.not forms', () => {
    it('not.toEqual fails for equal objects and passes for unequal', () => {
      expect(() => expect({ a: 1 }).not.toEqual({ a: 1 })).toThrow();
      expect({ a: 1 }).not.toEqual({ a: 2 });
    });
    it('not.toHaveBeenCalledWith fails when the spy was called with those args', () => {
      const spy = jasmine.createSpy('s');
      spy({ a: 1 });
      expect(() => expect(spy).not.toHaveBeenCalledWith({ a: 1 })).toThrow();
      expect(spy).not.toHaveBeenCalledWith({ a: 2 });
    });
  });

  describe('stricter-than-Jasmine pins (measured against jasmine-core 5.6.0)', () => {
    // These are EQUAL in Jasmine 5.6.0 but the shim treats them as NOT equal —
    // the safe direction. Pinned here so a future change that loosens them is
    // caught; do not "fix" these to match Jasmine's leniency.
    it('a sparse hole is not an explicit undefined', () => {
      expect(() => expect([1, , 3]).toEqual([1, undefined, 3])).toThrow();
    });
    it('a null-prototype object is not a plain object', () => {
      expect(() => expect(Object.assign(Object.create(null), { a: 1 })).toEqual({ a: 1 })).toThrow();
    });
    it('a boxed Number/String is not its primitive', () => {
      expect(() => expect(new Number(5)).toEqual(5 as unknown as Number)).toThrow();
      expect(() => expect(new String('x')).toEqual('x' as unknown as String)).toThrow();
    });
    it('an Error is not a different Error subclass with the same message', () => {
      expect(() => expect(new Error('m')).toEqual(new TypeError('m'))).toThrow();
      expect(new Error('m')).toEqual(new Error('m')); // same class, same message: equal
    });
    it('two Maps with different keys but all-undefined values are not equal', () => {
      // Jasmine reads a missing key's value as undefined and matches it against
      // the present undefined, so it calls these equal; the shim requires the
      // key to exist (identity), the safe direction.
      expect(() =>
        expect(new Map([['a', undefined]])).toEqual(new Map([['b', undefined]])),
      ).toThrow();
      // a real (non-undefined) value is told apart by key as before
      expect(new Map([['a', 1]])).not.toEqual(new Map([['b', 1]]));
    });
  });

  describe('toEqual — Set/Map subclass, Map keys, invalid Date (round-4 fixes)', () => {
    class MySet extends Set {}
    class MyMap extends Map {}
    const mkMyMap = () => {
      const m = new MyMap();
      m.set(1, 'a');
      return m;
    };
    it('a Set/Map subclass is NOT equal to the base type with the same contents', () => {
      expect(() => expect(new MySet(['a'])).toEqual(new Set(['a']))).toThrow();
      expect(() => expect(mkMyMap()).toEqual(new Map([[1, 'a']]))).toThrow();
    });
    it('same-subclass instances with the same contents stay equal', () => {
      expect(new MySet(['a'])).toEqual(new MySet(['a']));
      expect(mkMyMap()).toEqual(mkMyMap());
    });
    it('Map object keys are matched by identity, not deep equality', () => {
      const k = { id: 1 };
      expect(new Map([[k, 'v']])).toEqual(new Map([[k, 'v']])); // same key object: equal
      // distinct but deep-equal key objects: NOT equal (Jasmine looks keys up by identity)
      expect(() => expect(new Map([[{ id: 1 }, 'v']])).toEqual(new Map([[{ id: 1 }, 'v']]))).toThrow();
    });
    it('an asymmetric matcher used AS a Map key still matches', () => {
      // must be preserved when keys are compared by identity
      const sample = new Map<unknown, string>([[jasmine.objectContaining({ id: 1 }), 'v']]);
      expect(new Map<unknown, string>([[{ id: 1, extra: 9 }, 'v']])).toEqual(sample);
    });
    it('two invalid Dates are NOT equal; equal valid Dates are', () => {
      expect(new Date(1e12)).toEqual(new Date(1e12));
      expect(() => expect(new Date(NaN)).toEqual(new Date(NaN))).toThrow();
    });
  });

  describe('toHaveBeenCalledBefore (no interleaving, Jasmine 5.6.0)', () => {
    it('passes when every call to the first spy precedes the first call to the second', () => {
      const first = jasmine.createSpy('first');
      const second = jasmine.createSpy('second');
      first();
      first();
      second();
      expect(first).toHaveBeenCalledBefore(second);
    });
    it('FAILS when the calls are interleaved (a late first-spy call after the second spy)', () => {
      const first = jasmine.createSpy('first');
      const second = jasmine.createSpy('second');
      first();
      second();
      first(); // interleaved — Jasmine rejects this; min-vs-min would wrongly pass
      expect(() => expect(first).toHaveBeenCalledBefore(second)).toThrow();
    });
  });

  // --- No-assertion gate ------------------------------------------------
  // karma.conf.js on the base commit set `failSpecWithNoExpectations: true`, so
  // a spec that ran no expectation FAILED. vitest-base.config.mts restores it
  // via `test.expect.requireAssertions`. These entries are the permanent guard:
  // each body runs NO expectation, so the gate makes it throw; `it.fails`
  // inverts, so each passes ONLY while the gate is active. If the gate ever
  // regresses, they fail loudly.
  describe('no-assertion gate (requireAssertions)', () => {
    // The builder's injected global `it` has no `.fails` modifier; the `it`
    // imported from 'vitest' does, and registers into the current suite the
    // same way, so use it just for these guards.
    vitestIt.fails('an empty test is failed by the gate', () => {
      // intentionally empty — no expect() call.
    });
    vitestIt.fails('a test whose only expectation is skipped by a condition is failed', () => {
      const shouldAssert = false;
      if (shouldAssert) {
        expect(1).toBe(1);
      }
    });
    vitestIt.fails('an async test that makes no expectation is failed', async () => {
      await Promise.resolve();
    });
  });
});
