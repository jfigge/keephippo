// build-release-notes.test.mjs — website/releases.html is GENERATED from
// website/release-notes.json by scripts/build-release-notes.mjs. These hold the
// notes to their shape, the committed page to the generator, and `make
// release`'s --add to what it may write. Run by `make site` (npm run test:site).
import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";

import { OUT, hasBody, readNotes, releaseEntry, renderReleasesPage, withRelease } from "./build-release-notes.mjs";

const semver = (v) => v.split(/[.-]/).slice(0, 3).map(Number);
const newer = (a, b) => {
  const [x, y] = [semver(a), semver(b)];
  for (let i = 0; i < 3; i++) if (x[i] !== y[i]) return x[i] > y[i];
  return false;
};

test("the notes run newest first, every release with its lines, each one line", () => {
  const { repo, releases } = readNotes();
  assert.equal(repo, "jfigge/keephippo");
  assert.ok(releases.length > 0);
  for (let i = 1; i < releases.length; i++) {
    assert.ok(newer(releases[i - 1].version, releases[i].version), `${releases[i - 1].version} before ${releases[i].version}`);
  }
  for (const r of releases) {
    assert.match(r.date, /^\d{4}-\d{2}-\d{2}$/);
    assert.ok(r.commits.length > 0 || r.note, `${r.version} lists its commits (or says why it has none)`);
    for (const c of r.commits) {
      assert.match(c.hash, /^[0-9a-f]{7,40}$/);
      assert.ok(c.summary.length > 0 && !c.summary.includes("\n"));
    }
  }
});

test("the committed page is what the generator writes", () => {
  assert.equal(readFileSync(OUT, "utf8"), renderReleasesPage(readNotes()), "website/releases.html is stale — run `make release-notes`");
});

test("--add: the commits since the last tag, the version bump left out, never over an existing release", () => {
  const entry = releaseEntry("0.5.0", "2026-12-04", ["872272b ci: add Release workflow", "abc1234 Release v0.4.0"]);
  assert.deepEqual(entry.commits, [{ hash: "872272b", summary: "ci: add Release workflow" }]);
  const notes = withRelease({ repo: "jfigge/keephippo", releases: [] }, entry);
  assert.throws(() => withRelease(notes, entry), /already lists 0\.5\.0/);
  assert.throws(() => withRelease(notes, { ...entry, version: "v0.6" }), /x\.y\.z/);
  assert.doesNotThrow(() => withRelease(notes, { ...entry, version: "0.6.0-rc.1" }));
  assert.equal(hasBody("Signed-off-by: A <a@b.c>\n"), false);
});
