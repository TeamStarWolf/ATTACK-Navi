import { defineConfig } from 'vitest/config';

// Runner config for @angular/build:unit-test (wired via the `test` target's
// `runnerConfig` option in angular.json). The builder merges this file's
// `optimizeDeps` into the Vitest/Vite project config (plugins.js).
//
// Why it exists: Rolldown (the Vite 8 dependency pre-bundler) has no option to
// support Zone.js/async-await, and the unit-test builder — unlike Angular's
// dev-server — does not add a downlevel target for Zone apps. Native `await`
// is invisible to Zone.js, so fakeAsync's tick() cannot drive @angular/router
// (whose recognize()/match() are native async) past NavigationStart and every
// fakeAsync router test hangs. Adding `es2016` to the pre-bundle transform
// target downlevels async/await in prebundled dependencies to a Zone-visible
// form — exactly what dev-server/vite/index.js does for Zone apps
// ("Rolldown doesn't have an option to support Zone.js/async-await, so we need
// to support es2016"). Guarded by src/testing/async-downlevel.probe.spec.ts.
export default defineConfig({
  optimizeDeps: {
    rolldownOptions: {
      transform: {
        target: ['es2016'],
      },
    },
  },
});
