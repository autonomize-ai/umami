// Container startup. Replaces scripts/start-docker.sh: the runtime image is node-22-slim, which has no
// shell. Runs the one-shot DB check/migration and tracker update as child processes (each exits on its
// own, and check-db.js relies on process.exit to signal failure), then loads the TLS entry in this
// process, so the server runs as PID 1 with no idle parent holding memory, as `exec node` did before.
import { spawnSync } from 'node:child_process';
import { createRequire } from 'node:module';

for (const script of ['scripts/check-db.js', 'scripts/update-tracker.js']) {
  const { status, signal, error } = spawnSync(process.execPath, [script], { stdio: 'inherit' });
  if (error) {
    console.error(`${script}: ${error.message}`);
    process.exit(1);
  }
  if (status !== 0) {
    // Same as `set -e`: a failed step stops the container before the server starts.
    process.exit(status ?? (signal ? 128 : 1));
  }
}

// .cjs: tls-server.cjs and the standalone server.js it loads are CommonJS.
createRequire(import.meta.url)('./tls-server.cjs');
