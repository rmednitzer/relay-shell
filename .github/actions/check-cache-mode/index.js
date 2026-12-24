// The runner exposes this report to JavaScript actions, not shell steps.
// GitHub enforces the workflow's cache-mode setting on the cache token.
if (process.env.ACTIONS_CACHE_MODE !== "none") {
  console.error("Expected the runner to report disabled Actions caching.");
  process.exitCode = 1;
}
