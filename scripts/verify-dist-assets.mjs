#!/usr/bin/env node
/**
 * Build guard: every hashed asset referenced by the built HTML/CSS must exist in dist/.
 *
 * Why this exists
 * ---------------
 * Astro's content layer caches rendered HTML inside `node_modules/.astro`
 * (the `data-store.json` store). That cache is *not* invalidated when an
 * integration changes what it emits (e.g. astro-expressive-code renaming its
 * stylesheet from `ec.<oldhash>.css` to `ec.<newhash>.css` after a dependency
 * bump). The reused HTML then points at a stylesheet that the current build
 * never emits, so the deployed page renders with a 404 stylesheet and all code
 * blocks lose their styling.
 *
 * The cache can also be restored across unrelated commits by CI cache
 * prefix-restore rules, which reproduces the same failure remotely.
 *
 * This script turns that silent breakage into a hard build failure: it scans
 * every built HTML/CSS file for `/_astro/...` references and fails the build
 * when any referenced file is missing from dist/.
 *
 * Usage: node scripts/verify-dist-assets.mjs [distDir]
 */

import { existsSync, readdirSync, readFileSync, statSync } from "node:fs";
import path from "node:path";
import process from "node:process";

const distDir = path.resolve(process.argv[2] ?? "dist");

if (!existsSync(distDir)) {
	console.error(`[verify-dist-assets] dist directory not found: ${distDir}`);
	process.exit(1);
}

/** @type {string[]} */
const htmlFiles = [];
/** @type {string[]} */
const cssFiles = [];

const walk = (dir) => {
	for (const entry of readdirSync(dir)) {
		const full = path.join(dir, entry);
		const stats = statSync(full);
		if (stats.isDirectory()) {
			walk(full);
			continue;
		}
		if (entry.endsWith(".html")) htmlFiles.push(full);
		else if (entry.endsWith(".css")) cssFiles.push(full);
	}
};

walk(distDir);

if (htmlFiles.length === 0) {
	console.error(
		`[verify-dist-assets] no HTML found in ${distDir} — refusing to pass.`,
	);
	process.exit(1);
}

/** Collect `/_astro/...` references from a text blob. */
const collectRefs = (text) => {
	const refs = new Set();
	const pattern = /\/(_astro\/[^"'`\s)]+)/g;
	for (const match of text.matchAll(pattern)) {
		refs.add(match[1]);
	}
	return refs;
};

/** reference -> files that mention it */
const refSources = new Map();

for (const file of [...htmlFiles, ...cssFiles]) {
	const text = readFileSync(file, "utf8");
	for (const ref of collectRefs(text)) {
		const sources = refSources.get(ref) ?? [];
		sources.push(path.relative(distDir, file));
		refSources.set(ref, sources);
	}
}

const missing = [];
for (const [ref, sources] of refSources) {
	// Strip query strings / fragments before probing the filesystem.
	const clean = ref.split(/[?#]/)[0];
	if (!existsSync(path.join(distDir, clean))) {
		missing.push({ ref: clean, sources });
	}
}

const totalRefs = refSources.size;

if (missing.length > 0) {
	console.error(
		"\n[verify-dist-assets] FAILED — built pages reference assets that do not exist:\n",
	);
	for (const { ref, sources } of missing) {
		const shown = [...new Set(sources)].slice(0, 5);
		console.error(`  missing: ${ref}`);
		console.error(
			`    referenced by: ${shown.join(", ")}${sources.length > shown.length ? ` (+${sources.length - shown.length} more)` : ""}`,
		);
	}
	console.error(
		"\nThis usually means a stale Astro content cache was reused.\n" +
			"Fix: clear the cache and rebuild, e.g. `pnpm run clean:astro && pnpm build`.\n",
	);
	process.exit(1);
}

console.log(
	`[verify-dist-assets] OK — ${totalRefs} hashed asset reference(s) across ${htmlFiles.length} HTML and ${cssFiles.length} CSS file(s) all resolve.`,
);
