// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Guard: the Vitest dependency pre-bundle must downlevel async/await.
//
// Zone.js cannot observe a NATIVE `await`, so Angular's Router — whose
// recognize()/match()/processSegmentGroup() are native `async` functions in
// @angular/router's fesm bundle — cannot be driven to completion by
// fakeAsync's tick(); a navigation stalls at NavigationStart and every
// fakeAsync router test hangs. Angular's dev-server downlevels this for Zone
// apps by adding `es2016` to the Rolldown pre-bundle target
// (@angular/build dev-server/vite/index.js: "Rolldown doesn't have an option
// to support Zone.js/async-await, so we need to support es2016"). The
// @angular/build:unit-test builder does NOT do this, so it is supplied by the
// runner config named below, wired through the `test` target's `runnerConfig`
// option in angular.json.
//
// This probe fails loudly, naming that file, if the downlevel ever stops
// happening (an Angular/Vite bump that moves the option, or the runnerConfig
// being dropped). `static async create` downlevels to a plain Function; left
// native it is an AsyncFunction. Under Karma (esbuild downlevels for Zone) it
// is already 'Function'.
import { describe, it, expect } from 'vitest';
import { RouterTestingHarness } from '@angular/router/testing';

const RUNNER_CONFIG = 'vitest-base.config.mts (wired via test.runnerConfig in angular.json)';

describe('async/await pre-bundle downlevel (Zone.js parity)', () => {
  it(`downlevels @angular/router async fns — else fakeAsync router tests hang; see ${RUNNER_CONFIG}`, () => {
    const kind = (RouterTestingHarness.create as unknown as { constructor: { name: string } })
      .constructor.name;
    expect(
      kind,
      `RouterTestingHarness.create is "${kind}". Expected "Function" (async/await downlevelled ` +
        `for Zone.js). "AsyncFunction" means the pre-bundle no longer downlevels async/await — ` +
        `check ${RUNNER_CONFIG}.`,
    ).toBe('Function');
  });
});
