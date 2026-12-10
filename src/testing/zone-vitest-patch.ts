// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Wire Angular's zone.js Vitest patch so `fakeAsync`/`tick`/`flush` work.
//
// The @angular/build:unit-test Vitest runner does not load a zone test-framework
// patch, and zone.js/testing only auto-patches Jasmine/Jest/Mocha — not Vitest.
// Without a patch, each test runs outside a ProxyZone and Angular's fakeAsync
// throws "Expected to be running in 'ProxyZone', but it was not found." zone.js
// ships the Vitest patch (zone.js/plugins/vitest-patch); it guards on a global
// `vitest` object and wraps the global describe/it/beforeEach/... in a
// SyncTestZone / ProxyZone.
//
// Import order matters and is guaranteed by ESM source order: the globals module
// publishes `globalThis.vitest` first, then the patch runs its guard. (Top-level
// await is unavailable in a Zone.js app, so this is two static imports, not an
// awaited dynamic import.) This file must be the FIRST setup file, before
// vitest-setup.ts, and relies on zone.js/testing (ProxyZoneSpec /
// SyncTestZoneSpec) already loaded via polyfills.
import './zone-vitest-globals';
import 'zone.js/plugins/vitest-patch';
