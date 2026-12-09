import { defineConfig, configDefaults } from 'vitest/config';

// The build/review loop stages whole candidate files under .buildreview*/ — including tests.
// They are working copies, not the suite, and must never run as if they were.
export default defineConfig({
  test: {
    exclude: [...configDefaults.exclude, '.buildreview*/**'],
    // job-file's "50 MB with bounded memory" check reads the process RSS. In the default thread pool every
    // test file shares one process, so parallel files inflated it (failed ~2 of 3 full runs, 12-09). Its own
    // process makes the number this file's alone.
    poolMatchGlobs: [['test/job-file.test.ts', 'forks']],
  },
});
