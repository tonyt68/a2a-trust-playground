/**
 * The suite fails closed. A browser suite that cannot find its browser must
 * not read as a pass: until 2026-11-30, `tests/e2e/run.mjs` printed SKIP and
 * exited 0 when Chrome was not at the macOS path, so `pnpm test:all` was green
 * on any machine without Chrome, with none of the browser checks run.
 */
import { describe, it, expect } from 'vitest';
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';

const RUNNER = fileURLToPath(new URL('./e2e/run.mjs', import.meta.url));
const MISSING = '/nonexistent/a2a-guard-test/chrome';

describe('the browser suite fails closed', () => {
  it('a browser that is not there is a failure, not a skip', () => {
    const r = spawnSync(process.execPath, [RUNNER], {
      env: { ...process.env, A2A_CHROME_PATH: MISSING }, encoding: 'utf8', timeout: 20_000,
    });
    expect(r.status, `exit ${r.status}; stdout: ${r.stdout.slice(0, 200)}`).not.toBe(0);
    expect(r.stderr).toMatch(/browser checks NOT RUN/);
    expect(r.stderr).toContain(MISSING);
    expect(r.stdout).not.toMatch(/\bpassed\b/);
  });

  it('the unit suite\'s timeouts are sized for slower hosts, in one place', async () => {
    const { default: config } = await import('../vitest.config.js');
    expect(config.test.testTimeout).toBeGreaterThanOrEqual(30_000);
    expect(config.test.hookTimeout).toBeGreaterThanOrEqual(60_000);
  });

  it('pnpm test and pnpm test:coverage regenerate the 24-hour certificate fixtures first', () => {
    const scripts = JSON.parse(readFileSync(new URL('../package.json', import.meta.url), 'utf8')).scripts;
    // Not a pretest script: pnpm-workspace.yaml's ignoreScripts skips those.
    expect(scripts.test).toMatch(/^sh scripts\/gen-cert-fixtures\.sh >\/dev\/null && vitest run/);
    expect(scripts['test:coverage']).toMatch(/^sh scripts\/gen-cert-fixtures\.sh >\/dev\/null && vitest run --coverage/);
  });
});
