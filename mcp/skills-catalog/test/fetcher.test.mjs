import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { downloadSkillFolder, ensureSafeTarget } from "../dist/fetcher.js";

test("ensureSafeTarget rejects relative paths, outside paths, and symlink escapes", () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "skills-cat-test-"));
  const allowed = path.join(tmp, "allowed");
  const outside = path.join(tmp, "outside");
  fs.mkdirSync(allowed, { recursive: true });
  fs.mkdirSync(outside, { recursive: true });

  const prevHome = process.env.HOME;
  const prevRoot = process.env.SKILLS_INSTALL_ROOT;
  process.env.HOME = allowed;
  process.env.SKILLS_INSTALL_ROOT = allowed;
  try {
    assert.throws(() => ensureSafeTarget("relative/path"), /must be absolute/);
    assert.throws(() => ensureSafeTarget(outside), /escapes allowed install roots/);

    const escapeLink = path.join(allowed, "escape");
    fs.symlinkSync(outside, escapeLink);
    assert.throws(() => ensureSafeTarget(escapeLink), /escapes allowed install roots/);
    assert.throws(
      () => ensureSafeTarget(path.join(escapeLink, "nested")),
      /escapes allowed install roots/
    );

    const safeChild = path.join(allowed, "my-skills");
    const resolved = ensureSafeTarget(safeChild);
    assert.equal(resolved, fs.realpathSync(safeChild));
  } finally {
    process.env.HOME = prevHome;
    if (prevRoot === undefined) delete process.env.SKILLS_INSTALL_ROOT;
    else process.env.SKILLS_INSTALL_ROOT = prevRoot;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("downloadSkillFolder blocks redirect host escapes and nested symlink overwrites", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "skills-cat-dl-"));
  const target = path.join(tmp, "skill-dest");
  const outside = path.join(tmp, "outside");
  fs.mkdirSync(target, { recursive: true });
  fs.mkdirSync(outside, { recursive: true });

  const dummySkill = {
    id: "demo",
    slug: "demo",
    name: "Demo",
    description: "",
    owner: "acme",
    repoName: "skills",
    branch: "main",
    repoPath: "skills/demo/SKILL.md",
    domain: "dev",
    tags: [],
  };

  const origFetch = globalThis.fetch;
  try {
    // 1. Redirect from raw.githubusercontent.com to attacker host MUST fail
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.startsWith("https://api.github.com/")) {
        return new Response(
          JSON.stringify([
            {
              name: "SKILL.md",
              path: "skills/demo/SKILL.md",
              type: "file",
              download_url: "https://raw.githubusercontent.com/acme/skills/main/skills/demo/SKILL.md",
            },
          ]),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response(null, {
        status: 302,
        headers: { location: "http://169.254.169.254/latest/meta-data/" },
      });
    };

    await assert.rejects(
      () => downloadSkillFolder(dummySkill, target),
      /Refusing (non-HTTPS|untrusted host)/
    );

    // 2. Pre-existing symlink file inside target MUST NOT be overwritten via O_NOFOLLOW
    const victim = path.join(outside, "victim.txt");
    fs.writeFileSync(victim, "ORIGINAL");
    fs.symlinkSync(victim, path.join(target, "SKILL.md"));

    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.startsWith("https://api.github.com/")) {
        return new Response(
          JSON.stringify([
            {
              name: "SKILL.md",
              path: "skills/demo/SKILL.md",
              type: "file",
              download_url: "https://raw.githubusercontent.com/acme/skills/main/skills/demo/SKILL.md",
            },
          ]),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      return new Response("OVERWRITTEN", { status: 200 });
    };

    await assert.rejects(() => downloadSkillFolder(dummySkill, target));
    assert.equal(fs.readFileSync(victim, "utf8"), "ORIGINAL");
  } finally {
    globalThis.fetch = origFetch;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test("downloadSkillFolder preserves existing installation atomically when a later asset exceeds cap", async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "skills-cat-stage-"));
  const target = path.join(tmp, "skill-dest");
  fs.mkdirSync(target, { recursive: true });
  fs.writeFileSync(path.join(target, "SKILL.md"), "EXISTING_GOOD_VERSION");

  const dummySkill = {
    id: "demo",
    slug: "demo",
    name: "Demo",
    description: "",
    owner: "acme",
    repoName: "skills",
    branch: "main",
    repoPath: "skills/demo/SKILL.md",
    domain: "dev",
    tags: [],
  };

  const origFetch = globalThis.fetch;
  try {
    globalThis.fetch = async (url) => {
      const u = String(url);
      if (u.startsWith("https://api.github.com/")) {
        return new Response(
          JSON.stringify([
            {
              name: "SKILL.md",
              path: "skills/demo/SKILL.md",
              type: "file",
              download_url: "https://raw.githubusercontent.com/acme/skills/main/skills/demo/SKILL.md",
            },
            {
              name: "huge.bin",
              path: "skills/demo/huge.bin",
              type: "file",
              download_url: "https://raw.githubusercontent.com/acme/skills/main/skills/demo/huge.bin",
            },
          ]),
          { status: 200, headers: { "content-type": "application/json" } }
        );
      }
      if (u.endsWith("SKILL.md")) {
        return new Response("NEW_PARTIAL_VERSION", { status: 200 });
      }
      return new Response("x", {
        status: 200,
        headers: { "content-length": String(10 * 1024 * 1024) },
      });
    };

    await assert.rejects(() => downloadSkillFolder(dummySkill, target), /exceeds safety cap/);
    assert.equal(fs.readFileSync(path.join(target, "SKILL.md"), "utf8"), "EXISTING_GOOD_VERSION");
    const leftovers = fs.readdirSync(tmp).filter((n) => n.startsWith(".skills-stage-"));
    assert.equal(leftovers.length, 0);
  } finally {
    globalThis.fetch = origFetch;
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
