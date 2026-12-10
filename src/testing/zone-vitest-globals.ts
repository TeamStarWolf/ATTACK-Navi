// ATTACK-Navi - Copyright (c) 2026 TeamStarWolf
// https://github.com/TeamStarWolf/ATTACK-Navi - MIT License
//
// Publishes a mutable `vitest` global that zone.js/plugins/vitest-patch guards
// on. Imported for its side effect by zone-vitest-patch.ts BEFORE the patch, so
// the guard passes. A plain object is enough: the patch only reads it to set a
// one-time marker and patches the real global describe/it/beforeEach itself.
(globalThis as Record<string, unknown>)['vitest'] ??= {};
