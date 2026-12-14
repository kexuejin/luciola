#!/usr/bin/env node
/**
 * Playwright automated visual-acceptance & screenshot script for luciola-remote-web.
 *
 * Launches the real `luciola-remote-web` binary, completes first-time QR pairing
 * via local stdin `[y/N]`, verifies live PTY / role popover / Chinese IME /
 * bookmark zero-QR reconnect in real Chromium, and saves 5 PNG screenshots.
 *
 * Usage:
 *   node crates/luciola-remote-web/scripts/verify-ui-screenshots.mjs
 *   node crates/luciola-remote-web/scripts/verify-ui-screenshots.mjs --out /tmp/luciola-shots
 *   node crates/luciola-remote-web/scripts/verify-ui-screenshots.mjs --bin /path/to/luciola-remote-web
 *
 * Prerequisite (one-time):
 *   npx playwright install chromium
 *   (or have Google Chrome installed on macOS with playwright package available)
 */

import { spawn } from 'node:child_process';
import { mkdirSync } from 'node:fs';
import { createInterface } from 'node:readline';
import path from 'node:path';
import process from 'node:process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, '../../..');

function parseArgs(argv) {
  const opts = {
    outDir: '/tmp/luciola-remote-web-screenshots',
    bin: null,
    virtualDisplay: process.platform === 'darwin',
    headed: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out' && argv[i + 1]) opts.outDir = path.resolve(argv[++i]);
    else if (a === '--bin' && argv[i + 1]) opts.bin = path.resolve(argv[++i]);
    else if (a === '--no-virtual-display') opts.virtualDisplay = false;
    else if (a === '--headed') opts.headed = true;
    else if (a === '-h' || a === '--help') {
      console.log(
        'Usage: node verify-ui-screenshots.mjs [--out <dir>] [--bin <binary>] [--no-virtual-display] [--headed]',
      );
      process.exit(0);
    }
  }
  return opts;
}

async function loadPlaywright() {
  try {
    return await import('playwright');
  } catch {
    try {
      return await import('playwright-core');
    } catch {
      console.error(
        'Playwright not found. Install once with:\n  npm install -D playwright && npx playwright install chromium',
      );
      process.exit(2);
    }
  }
}

function spawnHost(opts) {
  const hostArgs = ['--port', '0', '--domain', 'localhost', '--idle-mins', '2'];
  if (opts.virtualDisplay) hostArgs.push('--virtual-display', '1280x720');

  const cmd = opts.bin || 'cargo';
  const args = opts.bin
    ? hostArgs
    : ['run', '--offline', '-p', 'luciola-remote-web', '--', ...hostArgs];

  return spawn(cmd, args, {
    cwd: REPO_ROOT,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
}

function waitForPairUrl(child, timeoutMs = 45000) {
  return new Promise((resolve, reject) => {
    const timer = setTimeout(() => {
      reject(new Error(`Timed out (${timeoutMs}ms) waiting for luciola-remote-web URL`));
    }, timeoutMs);

    const rl = createInterface({ input: child.stdout });
    rl.on('line', (line) => {
      if (line.startsWith('URL:')) {
        clearTimeout(timer);
        resolve(line.slice(4).trim());
      }
    });

    let stderrBuf = '';
    child.stderr.on('data', (chunk) => {
      stderrBuf += chunk.toString();
    });
    child.on('exit', (code) => {
      clearTimeout(timer);
      reject(new Error(`luciola-remote-web exited early (code=${code}):\n${stderrBuf}`));
    });
  });
}

async function main() {
  const opts = parseArgs(process.argv.slice(2));
  mkdirSync(opts.outDir, { recursive: true });

  const pw = await loadPlaywright();
  const host = spawnHost(opts);
  const cleanup = () => {
    try {
      host.kill('SIGINT');
    } catch {}
  };
  process.on('SIGINT', cleanup);
  process.on('SIGTERM', cleanup);

  let browser;
  const consoleErrors = [];
  const shots = [];

  try {
    const pairUrl = await waitForPairUrl(host);
    const bookmarkUrl = pairUrl.split('#')[0];
    console.log(`[host] ready: ${pairUrl}`);

    try {
      browser = await pw.chromium.launch({ headless: !opts.headed });
    } catch {
      browser = await pw.chromium.launch({ channel: 'chrome', headless: !opts.headed });
    }

    // Use a single BrowserContext so IndexedDB P-256 identity persists for Step 5 bookmark reconnect.
    const context = await browser.newContext({
      ignoreHTTPSErrors: true,
      viewport: { width: 1280, height: 800 },
      deviceScaleFactor: 2,
    });

    const page = await context.newPage();
    page.on('pageerror', (err) => consoleErrors.push(String(err)));
    page.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(msg.text());
    });

    // Step 1: Open #pair= URL and approve first-time pairing via local stdin `y\n`.
    await page.goto(pairUrl, { waitUntil: 'domcontentloaded' });
    await page.waitForTimeout(500);
    host.stdin.write('y\n');

    await page.waitForFunction(
      () => {
        const el = document.getElementById('telemetry');
        return el && !el.textContent.includes('连接中');
      },
      null,
      { timeout: 10000 },
    );
    await page.waitForTimeout(800);

    const shot1 = path.join(opts.outDir, '01-desktop-viewonly.png');
    await page.screenshot({ path: shot1 });
    shots.push(shot1);
    console.log(`[shot 1/5] ${shot1}`);

    // Step 2: Open settings popover (role switch + display list) and attempt Interactive upgrade.
    await page.click('#btnMenu');
    await page.waitForSelector('#popover.open', { timeout: 3000 });
    await page.click('#roleInteractive');
    await page.waitForTimeout(700);

    const shot2 = path.join(opts.outDir, '02-role-popover-displays.png');
    await page.screenshot({ path: shot2 });
    shots.push(shot2);
    console.log(`[shot 2/5] ${shot2}`);

    // Close popover before opening IME & touch dock.
    await page.click('#btnMenu');

    // Step 3: Open Chinese IME bar & Touch Dock.
    await page.click('#btnIme');
    await page.click('#btnDock');
    await page.fill('#imeInput', '你好萤火 · Luciola Remote');
    await page.waitForTimeout(300);

    const shot3 = path.join(opts.outDir, '03-ime-and-touch-dock.png');
    await page.screenshot({ path: shot3 });
    shots.push(shot3);
    console.log(`[shot 3/5] ${shot3}`);

    // Close IME & touch dock before terminal test.
    await page.click('#btnIme');
    await page.click('#btnDock');

    // Step 4: Switch to Terminal tab, send real command over PTY, wait for echo, screenshot.
    await page.click('#btnTerminal');
    await page.waitForSelector('#terminal-view:not(.hidden)', { timeout: 3000 });
    await page.waitForTimeout(400);
    await page.keyboard.type('echo LUCIOLA_PLAYWRIGHT_PTY_OK && uname -sm');
    await page.keyboard.press('Enter');

    await page.waitForFunction(
      () => {
        const tc = document.getElementById('term-container');
        return tc && tc.textContent.includes('LUCIOLA_PLAYWRIGHT_PTY_OK');
      },
      null,
      { timeout: 8000 },
    );
    await page.waitForTimeout(300);

    const shot4 = path.join(opts.outDir, '04-terminal-live-pty.png');
    await page.screenshot({ path: shot4 });
    shots.push(shot4);
    console.log(`[shot 4/5] ${shot4}`);

    // Step 5: Close page and reopen clean bookmark URL (no #pair= token, no stdin `y`).
    await page.close();
    const page2 = await context.newPage();
    page2.on('pageerror', (err) => consoleErrors.push(`page2: ${err}`));
    page2.on('console', (msg) => {
      if (msg.type() === 'error') consoleErrors.push(`page2: ${msg.text()}`);
    });
    page2.on('websocket', (ws) => {
      ws.on('framereceived', (f) => {
        if (typeof f.payload === 'string') console.log(`[page2 ws<-] ${f.payload.slice(0, 160)}`);
      });
      ws.on('framesent', (f) => {
        if (typeof f.payload === 'string') console.log(`[page2 ws->] ${f.payload.slice(0, 160)}`);
      });
    });

    await page2.goto(bookmarkUrl, { waitUntil: 'domcontentloaded' });
    try {
      await page2.waitForFunction(
        () => {
          const el = document.getElementById('telemetry');
          return el && !el.textContent.includes('连接中');
        },
        null,
        { timeout: 10000 },
      );
    } catch (err) {
      const diag = await page2.evaluate(() => ({
        telemetry: document.getElementById('telemetry')?.textContent,
        toast: document.getElementById('toast')?.textContent,
        role: document.getElementById('roleBadge')?.textContent,
      }));
      console.error('[page2 timeout diag]', JSON.stringify({ diag, consoleErrors }));
      await page2.screenshot({ path: path.join(opts.outDir, '05-debug-timeout.png') });
      throw err;
    }
    await page2.waitForTimeout(600);

    const shot5 = path.join(opts.outDir, '05-bookmark-reconnect.png');
    await page2.screenshot({ path: shot5 });
    shots.push(shot5);
    console.log(`[shot 5/5] ${shot5}`);

    await page2.click('#btnDisconnect');
    await page2.waitForTimeout(200);
    await context.close();

    console.log(
      JSON.stringify(
        {
          status: 'PASS',
          screenshots: shots,
          consoleErrors,
        },
        null,
        2,
      ),
    );
  } finally {
    if (browser) await browser.close().catch(() => {});
    cleanup();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
