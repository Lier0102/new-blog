#!/usr/bin/env node
/**
 * Self-healing build pipeline.
 *
 * 1. `astro build`
 * 2. `verify-dist-assets` — every `/_astro/...` reference in the built output
 *    must resolve to a file that actually exists in `dist/`.
 * 3. If (2) fails, the Astro content-layer cache (`node_modules/.astro`) was
 *    stale: Astro caches rendered HTML and does *not* invalidate that cache when
 *    an integration changes its output (e.g. astro-expressive-code renaming its
 *    stylesheet to `ec.<newhash>.css` after a dependency bump). The cached HTML
 *    then points at a stylesheet this build never emits → 404 → unstyled code
 *    blocks. Clearing the cache and rebuilding fixes it.
 * 4. `pagefind --site dist` (search index) runs last, on the final output.
 *
 * Exit codes: 0 = success, non-zero = the build (or the verification) failed.
 */

import { spawnSync } from "node:child_process";
import { existsSync, rmSync } from "node:fs";
import path from "node:path";
import process from "node:process";

const root = process.cwd();
const isWindows = process.platform === "win32";
const astroCacheDir = path.join(root, "node_modules", ".astro");
const verifier = path.join(root, "scripts", "verify-dist-assets.mjs");

/** Resolve a locally installed CLI, falling back to PATH lookup. */
const localBin = (name) => {
	const candidate = path.join(
		root,
		"node_modules",
		".bin",
		isWindows ? `${name}.cmd` : name,
	);
	return existsSync(candidate) ? candidate : name;
};

/** Run a command, inheriting stdio. Returns the exit status (or 1 on spawn failure). */
const run = (command, args) => {
	const result = spawnSync(command, args, {
		stdio: "inherit",
		shell: isWindows,
	});
	if (result.error) {
		console.error(
			`[build] failed to spawn \`${command}\`: ${result.error.message}`,
		);
		return 1;
	}
	return result.status ?? 1;
};

const astroBuild = () => run(localBin("astro"), ["build"]);
const verifyDist = () => run(process.execPath, [verifier]);

console.log("[build] astro build");
let status = astroBuild();
if (status !== 0) {
	process.exit(status);
}

console.log("[build] verifying built asset references");
status = verifyDist();

if (status !== 0) {
	console.warn(
		"\n[build] built pages reference missing assets — the Astro content cache is stale.\n" +
			"[build] clearing node_modules/.astro and rebuilding once...\n",
	);
	rmSync(astroCacheDir, { recursive: true, force: true });

	console.log("[build] astro build (clean cache)");
	status = astroBuild();
	if (status !== 0) {
		process.exit(status);
	}

	console.log("[build] verifying built asset references (after cache clear)");
	status = verifyDist();
	if (status !== 0) {
		console.error(
			"[build] asset verification still failing after a clean rebuild.",
		);
		process.exit(status);
	}
}

console.log("[build] pagefind");
status = run(localBin("pagefind"), ["--site", "dist"]);
if (status !== 0) {
	process.exit(status);
}

console.log("[build] done");
