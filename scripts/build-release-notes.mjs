// build-release-notes.mjs — write website/releases.html, the website's release
// notes, FROM website/release-notes.json: every release, newest first, one
// line per commit that went into it. Rest Hippo's script of the same name,
// ported: the logic is the same, the page is drawn in this site's site.css.
//
// The JSON is the record and the page a projection of it. `make release-notes`
// re-renders the page (as does `make site`), and the committed copy is held to
// the JSON by scripts/build-release-notes.test.mjs. hippoherd.com reads the
// same JSON for Keep Hippo's "What's changed".
//
// The rule for a line: a commit whose message is a single line (trailers such
// as Signed-off-by don't count) is listed as that line, verbatim; a commit with
// a longer message is listed as a SUMMARY of the whole message, written by hand.
// A NEW release's entry is added by `make release` through `--add`: one line
// per commit since the last tag, each its subject. `--add` names the commits
// that have a longer message — replace their lines in the JSON with a summary,
// then run `make release-notes`. A release may also carry a `note`, a sentence
// shown above its lines (e.g. a rebuild with no commits of its own).
//
// Plain Node with no dependencies beyond git for `--add`.
//
//   node scripts/build-release-notes.mjs                 # render the page
//   node scripts/build-release-notes.mjs --add 1.20.0    # add 1.20.0, render
import { execFileSync } from "node:child_process";
import { readFileSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), "..");
export const NOTES = resolve(ROOT, "website/release-notes.json");
export const OUT = resolve(ROOT, "website/releases.html");
// scripts/release.sh accepts a pre-release suffix (1.2.3-rc.1), so this does too.
const VERSION_RE = /^\d+\.\d+\.\d+(?:[-.][0-9A-Za-z.-]+)?$/;

/** HTML-escape text for element content and attribute values. */
export const esc = (s) =>
  String(s)
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");

/** The release commits `make release` itself makes, which are not news. */
export const isReleaseCommit = (subject) => /^Release v\d+\.\d+\.\d+$/.test(subject); // prettier-ignore

/**
 * A release's entry from its commits, oldest first, as `git log --format=%h
 * %s` lines. The version bump `make release` commits is left out.
 * @param {string} version
 * @param {string} date - YYYY-MM-DD
 * @param {string[]} lines
 * @returns {{version: string, date: string, commits: Array<{hash: string, summary: string}>}}
 */
export function releaseEntry(version, date, lines) {
  const commits = lines
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const at = line.indexOf(" ");
      return { hash: line.slice(0, at), summary: line.slice(at + 1).trim() };
    })
    .filter((c) => c.hash && !isReleaseCommit(c.summary));
  return { version, date, commits };
}

/**
 * The notes with `entry` added at the top. A version already listed is
 * refused: its lines may have been edited by hand, and a re-run must never
 * overwrite them.
 */
export function withRelease(notes, entry) {
  if (!VERSION_RE.test(entry.version)) {
    throw new Error(`not an x.y.z version: ${entry.version}`);
  }
  if (notes.releases.some((r) => r.version === entry.version)) {
    throw new Error(`release-notes.json already lists ${entry.version}`);
  }
  return { ...notes, releases: [entry, ...notes.releases] };
}

const git = (...args) =>
  execFileSync("git", args, { cwd: ROOT, encoding: "utf8" }).trim();

const TRAILER_RE = /^[a-z][\w-]*-by:|^claude-session:/i;

/**
 * Whether a commit message body (everything after the subject) says anything
 * beyond trailers such as Signed-off-by — i.e. whether its release-note line
 * should be a summary rather than the subject verbatim.
 * @param {string} body
 */
export const hasBody = (body) =>
  body.split("\n").some((l) => l.trim() && !TRAILER_RE.test(l.trim()));

/** Hashes of the commits in `range` whose message is more than one line. */
function multiLineCommits(range) {
  const out = git("log", "--no-merges", "--format=%h%x00%b%x1e", range);
  return out
    .split("\x1e")
    .map((rec) => rec.trim().split("\0"))
    .filter(([hash, body = ""]) => hash && hasBody(body))
    .map(([hash]) => hash);
}

/** The range from the last release tag to HEAD. */
function sinceLastTag() {
  const last = git("describe", "--tags", "--abbrev=0", "--match", "v[0-9]*.[0-9]*.[0-9]*", "HEAD"); // prettier-ignore
  return `${last}..HEAD`;
}

/** The commits in `range`, oldest first, as `%h %s` lines. */
function commitLines(range) {
  const log = git("log", "--reverse", "--no-merges", "--format=%h %s", range); // prettier-ignore
  return log ? log.split("\n") : [];
}

function today() {
  const d = new Date();
  const pad = (n) => String(n).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}`;
}

function renderRelease(repo, r) {
  const note = r.note ? `\n      <p class="release-note">${esc(r.note)}</p>` : "";
  const items = r.commits
    .map(
      (c) =>
        `        <li><a class="commit" href="https://github.com/${repo}/commit/${esc(c.hash)}" rel="noopener noreferrer">${esc(c.hash)}</a><span>${esc(c.summary)}</span></li>`,
    )
    .join("\n");
  const list = items ? `\n      <ul>\n${items}\n      </ul>` : "";
  const id = `v${r.version}`;
  return `    <section class="release" id="${id}">
      <h2>${id} <span class="release-date">${esc(r.date)}</span><a class="release-link" href="https://github.com/${repo}/releases/tag/${id}" rel="noopener noreferrer">Release on GitHub →</a></h2>${note}${list}
    </section>`;
}

/**
 * The whole of website/releases.html, in the site's own chrome (site.css, the
 * header and footer of downloads.html).
 * @param {{repo: string, releases: Array}} notes
 * @returns {string}
 */
export function renderReleasesPage(notes) {
  const { repo, releases } = notes;
  const description = "What changed in every keephippo release, one line for each change.";
  return `<!doctype html>
<!-- GENERATED by scripts/build-release-notes.mjs from website/release-notes.json
     — do not edit by hand. Change the JSON, then run \`node scripts/build-release-notes.mjs\`. -->
<html lang="en">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>Release notes — keephippo</title>
  <meta name="description" content="${esc(description)}">
  <link rel="canonical" href="https://keephippo.com/releases.html">
  <link rel="icon" type="image/png" sizes="32x32" href="/icons/32x32.png">
  <link rel="apple-touch-icon" href="/icons/256x256.png">
  <meta property="og:title" content="Release notes — keephippo">
  <meta property="og:description" content="${esc(description)}">
  <meta property="og:image" content="https://keephippo.com/og-image.png">
  <meta property="og:url" content="https://keephippo.com/releases.html">
  <meta name="twitter:card" content="summary_large_image">
  <link rel="stylesheet" href="/site.css">
  <style>
    .release { margin-top: 40px; }
    .release h2 { display: flex; align-items: baseline; gap: 12px; flex-wrap: wrap; font-size: 1.3rem; padding-bottom: 8px; margin-bottom: 6px; border-bottom: 1px solid var(--border); }
    .release-date { font-size: 0.85rem; font-weight: 600; color: var(--muted); }
    .release-link { font-size: 0.85rem; font-weight: 600; margin-left: auto; }
    .release-note { color: var(--muted); font-style: italic; margin: 10px 0 4px; }
    .release ul { list-style: none; margin: 0; padding: 0; }
    .release li { display: flex; gap: 14px; padding: 6px 0; border-bottom: 1px solid var(--border); color: var(--muted); }
    .release li:last-child { border-bottom: none; }
    .release li a.commit { flex-shrink: 0; font-family: var(--mono); font-size: 0.82rem; padding-top: 2px; color: var(--muted); }
    .release li a.commit:hover { color: var(--accent); }
  </style>
</head>
<body>
  <header class="site"><div class="wrap bar">
    <a class="brand" href="/"><img src="/icons/64x64.png" alt=""> keephippo</a>
    <nav>
      <a href="/features.html">Features</a>
      <a href="/docs/">Docs</a>
      <a href="https://hippoherd.com">Visit the Herd</a>
      <a href="/vs-vault.html" class="hide-sm">vs. Vault</a>
      <a href="https://github.com/${repo}">GitHub</a>
      <a href="https://github.com/sponsors/jfigge" class="btn ghost">Sponsor</a>
    </nav>
  </div></header>

  <main class="wrap" style="padding-top:44px;padding-bottom:40px;max-width:820px">
    <h1>Release notes</h1>
    <p class="muted">
      Every keephippo release, newest first, with one line for each change that went
      into it. Each change links to its commit, and each release to its page on
      <a href="https://github.com/${repo}/releases">GitHub Releases</a>, where its
      binaries are. The latest is always on the <a href="/downloads.html">Downloads</a> page.
    </p>

${releases.map((r) => renderRelease(repo, r)).join("\n\n")}
  </main>

  <footer class="site"><div class="wrap">
    <div class="cols">
      <div class="col">
        <a class="brand" href="/"><img src="/icons/64x64.png" width="24" height="24" alt=""> keephippo</a>
        <p class="muted" style="max-width:320px">A from-scratch, Vault-compatible secrets manager. Independent and not affiliated with HashiCorp/IBM.</p>
      </div>
      <div class="col"><h5>Product</h5>
        <a href="/features.html">Features</a>
        <a href="/downloads.html">Downloads</a>
        <a href="/releases.html">Release notes</a>
        <a href="/vs-vault.html">vs. Vault</a>
      </div>
      <div class="col"><h5>Docs</h5>
        <a href="/docs/">User guide</a>
        <a href="https://github.com/${repo}">Source</a>
        <a href="/privacy.html">Privacy</a>
      </div>
      <div class="col"><h5>Community</h5>
        <a href="https://github.com/${repo}/issues">Issues</a>
        <a href="https://github.com/sponsors/jfigge">Sponsor</a>
      </div>
    </div>
    <p class="fine">© 2026 keephippo · Licensed under MPL-2.0 · "Vault" and "HashiCorp" are trademarks of their respective owners.</p>
  </div></footer>
</body>
</html>
`;
}

export const readNotes = () => JSON.parse(readFileSync(NOTES, "utf8"));

// ── Build ─────────────────────────────────────────────────────────────────────
// Only write when run directly, so a test can import the renderer.
const IS_MAIN =
  process.argv[1] && pathToFileURL(process.argv[1]).href === import.meta.url;

if (IS_MAIN) {
  let notes = readNotes();
  const at = process.argv.indexOf("--add");
  if (at !== -1) {
    const version = process.argv[at + 1] ?? "";
    const range = sinceLastTag();
    const entry = releaseEntry(version, today(), commitLines(range));
    notes = withRelease(notes, entry);
    writeFileSync(NOTES, `${JSON.stringify(notes, null, 2)}\n`);
    console.log(
      `Added v${version} to website/release-notes.json (${entry.commits.length} commits)`,
    );
    const listed = new Set(entry.commits.map((c) => c.hash));
    const toSummarize = multiLineCommits(range).filter((h) => listed.has(h));
    if (toSummarize.length) {
      console.log(
        `  These commits have a multi-line message — replace their subject line with a summary of the message:\n    ${toSummarize.join(" ")}`,
      );
    }
  }
  writeFileSync(OUT, renderReleasesPage(notes));
  console.log(
    `Wrote website/releases.html (${notes.releases.length} releases)`,
  );
}
