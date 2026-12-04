import crypto from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import { constants as fsConstants, existsSync, lstatSync, mkdirSync, realpathSync, rmSync } from "node:fs";
import { CatalogSkill, folderRawUrl, rawUrl } from "./catalog.js";

const UA = "skills-mcp/0.1 (+https://github.com/gengirish/skills-mcp)";
const FETCH_TIMEOUT_MS = 15_000;
const MAX_REDIRECTS = 3;
const MAX_FILE_BYTES = 5 * 1024 * 1024;
const MAX_TOTAL_BYTES = 25 * 1024 * 1024;
const MAX_FILES = 100;
const MAX_DEPTH = 8;

const ALLOWED_RAW_HOSTS = new Set([
  "raw.githubusercontent.com",
  "objects.githubusercontent.com",
]);
const ALLOWED_API_HOSTS = new Set(["api.github.com"]);

function validateAllowedHttpsUrl(raw: string, allowedHosts: Set<string>): URL {
  const parsed = new URL(raw);
  if (parsed.protocol !== "https:") {
    throw new Error(`Refusing non-HTTPS URL: ${raw}`);
  }
  const host = parsed.hostname.toLowerCase();
  if (!allowedHosts.has(host)) {
    throw new Error(`Refusing untrusted host '${host}' for URL: ${raw}`);
  }
  return parsed;
}

async function fetchSafe(
  initialUrl: string,
  allowedHosts: Set<string>,
  opts: { apiHeaders?: boolean } = {}
): Promise<Response> {
  let currentUrl = validateAllowedHttpsUrl(initialUrl, allowedHosts);
  for (let hop = 0; hop <= MAX_REDIRECTS; hop++) {
    const headers: Record<string, string> = opts.apiHeaders
      ? {
          "User-Agent": UA,
          Accept: "application/vnd.github+json",
        }
      : { "User-Agent": UA };
    // Never forward GITHUB_TOKEN to any host other than api.github.com.
    if (opts.apiHeaders && currentUrl.hostname.toLowerCase() === "api.github.com") {
      const token = process.env.GITHUB_TOKEN;
      if (token) headers["Authorization"] = `Bearer ${token}`;
    }

    const res = await fetch(currentUrl.toString(), {
      headers,
      redirect: "manual",
      signal: AbortSignal.timeout(FETCH_TIMEOUT_MS),
    });

    if (res.status >= 300 && res.status < 400) {
      const loc = res.headers.get("location");
      if (!loc) {
        throw new Error(`Redirect (${res.status}) without Location header from ${currentUrl}`);
      }
      if (hop === MAX_REDIRECTS) {
        throw new Error(`Too many redirects fetching ${initialUrl}`);
      }
      const nextUrl = new URL(loc, currentUrl).toString();
      currentUrl = validateAllowedHttpsUrl(nextUrl, allowedHosts);
      continue;
    }
    return res;
  }
  throw new Error(`Redirect loop fetching ${initialUrl}`);
}

async function readBoundedBytes(res: Response, maxBytes: number): Promise<Buffer> {
  const cl = res.headers.get("content-length");
  if (cl) {
    const parsed = Number(cl);
    if (Number.isFinite(parsed) && parsed > maxBytes) {
      throw new Error(`Remote file exceeds safety cap (${parsed} > ${maxBytes} bytes)`);
    }
  }
  if (!res.body) {
    const buf = Buffer.from(await res.arrayBuffer());
    if (buf.length > maxBytes) {
      throw new Error(`Remote file exceeds safety cap (${buf.length} > ${maxBytes} bytes)`);
    }
    return buf;
  }
  const reader = res.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  try {
    while (true) {
      const { done, value } = await reader.read();
      if (done) break;
      if (!value) continue;
      total += value.byteLength;
      if (total > maxBytes) {
        await reader.cancel();
        throw new Error(`Remote file exceeds safety cap (${total} > ${maxBytes} bytes)`);
      }
      chunks.push(value);
    }
  } finally {
    reader.releaseLock();
  }
  return Buffer.concat(chunks, total);
}

export async function fetchSkillContent(skill: CatalogSkill): Promise<string> {
  // Try the configured branch, then fall back to "master".
  const branches = Array.from(new Set([skill.branch, "master", "main"]));
  let lastErr: unknown = null;
  for (const branch of branches) {
    const url = rawUrl({ ...skill, branch });
    try {
      const res = await fetchSafe(url, ALLOWED_RAW_HOSTS);
      if (res.ok) {
        const buf = await readBoundedBytes(res, MAX_FILE_BYTES);
        return buf.toString("utf8");
      }
      lastErr = new Error(`${res.status} ${res.statusText} for ${url}`);
    } catch (e) {
      lastErr = e;
    }
  }
  throw lastErr ?? new Error("Failed to fetch skill content");
}

type GhEntry = {
  name: string;
  path: string;
  type: "file" | "dir";
  download_url: string | null;
};

async function listFolder(
  skill: CatalogSkill,
  subPath?: string
): Promise<GhEntry[]> {
  const url = subPath
    ? `https://api.github.com/repos/${skill.owner}/${skill.repoName}/contents/${subPath}?ref=${encodeURIComponent(skill.branch)}`
    : folderRawUrl(skill);
  const res = await fetchSafe(url, ALLOWED_API_HOSTS, { apiHeaders: true });
  if (!res.ok) {
    if (res.status === 403) {
      throw new Error(
        `GitHub API rate-limited (403). Set GITHUB_TOKEN env var to raise the limit.`
      );
    }
    throw new Error(`GitHub API ${res.status}: ${url}`);
  }
  const buf = await readBoundedBytes(res, MAX_FILE_BYTES);
  const data = JSON.parse(buf.toString("utf8")) as GhEntry | GhEntry[];
  return Array.isArray(data) ? data : [data];
}

function ensureNoSymlinkDir(safeRoot: string, targetDir: string): void {
  const rel = path.relative(safeRoot, targetDir);
  if (rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Refusing directory outside target root: ${targetDir}`);
  }
  let cur = safeRoot;
  if (!existsSync(cur)) {
    mkdirSync(cur, { recursive: true });
  }
  const rootStat = lstatSync(cur);
  if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
    throw new Error(`Refusing symlink or non-directory skill root: ${cur}`);
  }
  if (!rel) return;
  for (const seg of rel.split(path.sep)) {
    if (!seg || seg === "." || seg === "..") {
      throw new Error(`Invalid path segment '${seg}' in ${targetDir}`);
    }
    cur = path.join(cur, seg);
    if (existsSync(cur)) {
      const st = lstatSync(cur);
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refusing symlink or non-directory component: ${cur}`);
      }
    } else {
      mkdirSync(cur, { mode: 0o755 });
    }
  }
}

async function downloadFileTo(
  url: string,
  safeRoot: string,
  dest: string,
  remainingTotalBytes: number
): Promise<number> {
  const res = await fetchSafe(url, ALLOWED_RAW_HOSTS);
  if (!res.ok) throw new Error(`Failed to download ${url}: ${res.status}`);
  const cap = Math.min(MAX_FILE_BYTES, remainingTotalBytes);
  const buf = await readBoundedBytes(res, cap);
  ensureNoSymlinkDir(safeRoot, path.dirname(dest));
  const resolvedDest = resolveRealOrParent(dest);
  if (!resolvedDest.startsWith(safeRoot + path.sep)) {
    throw new Error(`Refusing file write outside target root: ${dest}`);
  }
  const fh = await fs.open(
    dest,
    fsConstants.O_WRONLY | fsConstants.O_CREAT | fsConstants.O_TRUNC | fsConstants.O_NOFOLLOW,
    0o644
  );
  try {
    await fh.writeFile(buf);
  } finally {
    await fh.close();
  }
  return buf.length;
}

/**
 * Recursively downloads the skill folder into a sibling staging directory and atomically
 * replaces `targetDir` only after every file passes safety & size caps, keeping any existing
 * installation intact on partial failure.
 * Returns the list of written files (relative paths).
 */
export async function downloadSkillFolder(
  skill: CatalogSkill,
  targetDir: string
): Promise<string[]> {
  const safeRoot = resolveRealOrParent(targetDir);
  if (existsSync(safeRoot) && lstatSync(safeRoot).isSymbolicLink()) {
    throw new Error(`Refusing symlink target directory: ${safeRoot}`);
  }
  const parentDir = path.dirname(safeRoot);
  if (!existsSync(parentDir)) {
    mkdirSync(parentDir, { recursive: true });
  }
  const stageRoot = path.join(parentDir, `.skills-stage-${crypto.randomUUID()}`);
  mkdirSync(stageRoot, { mode: 0o755 });
  const safeStageRoot = realpathSync(stageRoot);

  const written: string[] = [];
  let totalBytes = 0;

  const startFolder = skill.repoPath.split("/").slice(0, -1).join("/");
  const expectedPrefix = startFolder ? `${startFolder}/` : "";

  async function walk(remoteSubPath: string, localSubDir: string, depth: number) {
    if (depth > MAX_DEPTH) {
      throw new Error(`Skill folder recursion depth exceeded (${MAX_DEPTH})`);
    }
    const entries = await listFolder(skill, remoteSubPath);
    for (const e of entries) {
      const relName = e.name;
      if (
        !relName ||
        relName === "." ||
        relName === ".." ||
        relName.includes("/") ||
        relName.includes("\\")
      ) {
        throw new Error(`Refusing unsafe skill entry name: ${relName}`);
      }
      const remoteParts = (e.path || "").split("/");
      if (
        remoteParts.some((p) => p === ".." || p === ".") ||
        (expectedPrefix && !e.path.startsWith(expectedPrefix))
      ) {
        throw new Error(`Refusing out-of-scope remote skill path: ${e.path}`);
      }
      const localPath = path.resolve(localSubDir, relName);
      const resolvedLocal = resolveRealOrParent(localPath);
      if (
        !localPath.startsWith(safeStageRoot + path.sep) ||
        !resolvedLocal.startsWith(safeStageRoot + path.sep)
      ) {
        throw new Error(`Refusing unsafe skill entry path outside target: ${relName}`);
      }
      if (e.type === "dir") {
        ensureNoSymlinkDir(safeStageRoot, localPath);
        await walk(e.path, localPath, depth + 1);
      } else if (e.type === "file" && e.download_url) {
        if (written.length >= MAX_FILES) {
          throw new Error(`Skill file count exceeded safety cap (${MAX_FILES})`);
        }
        validateAllowedHttpsUrl(e.download_url, ALLOWED_RAW_HOSTS);
        // Also reject overwriting an existing symlink at the final destination path.
        const finalDest = path.join(safeRoot, path.relative(safeStageRoot, localPath));
        if (existsSync(finalDest) && lstatSync(finalDest).isSymbolicLink()) {
          throw new Error(`Refusing symlink destination in target directory: ${finalDest}`);
        }
        const bytesWritten = await downloadFileTo(
          e.download_url,
          safeStageRoot,
          localPath,
          MAX_TOTAL_BYTES - totalBytes
        );
        totalBytes += bytesWritten;
        written.push(path.relative(safeStageRoot, localPath));
      }
    }
  }

  let backupDir: string | null = null;
  let hadExisting = false;
  let committed = false;

  try {
    await walk(startFolder, safeStageRoot, 0);
    // Atomically swap staged directory into safeRoot so existing installs survive any failure.
    backupDir = path.join(parentDir, `.skills-bak-${crypto.randomUUID()}`);
    hadExisting = existsSync(safeRoot);
    if (hadExisting) {
      if (lstatSync(safeRoot).isSymbolicLink()) {
        throw new Error(`Refusing symlink target directory: ${safeRoot}`);
      }
      await fs.rename(safeRoot, backupDir);
    }
    try {
      await fs.rename(safeStageRoot, safeRoot);
      committed = true;
    } catch (swapErr) {
      if (hadExisting && backupDir && existsSync(backupDir) && !existsSync(safeRoot)) {
        try {
          await fs.rename(backupDir, safeRoot);
        } catch {
          // best-effort rollback
        }
      }
      throw swapErr;
    }
  } catch (err) {
    rmSync(safeStageRoot, { recursive: true, force: true });
    throw err;
  }

  if (committed && hadExisting && backupDir && existsSync(backupDir)) {
    try {
      rmSync(backupDir, { recursive: true, force: true });
    } catch (cleanupErr) {
      const msg = cleanupErr instanceof Error ? cleanupErr.message : String(cleanupErr);
      console.warn(
        `[skills-catalog] Install succeeded, but failed to remove backup ${backupDir} (retained): ${msg}`
      );
    }
  }
  return written;
}

export function defaultIdeTarget(ide: string | undefined): string {
  const home = process.env.HOME || process.env.USERPROFILE || ".";
  switch ((ide ?? "cursor").toLowerCase()) {
    case "cursor":
      return path.join(home, ".cursor", "skills");
    case "claude-code":
    case "claude":
      return path.join(home, ".claude", "skills");
    case "codex":
      return path.join(home, ".codex", "skills");
    case "windsurf":
      return path.join(home, ".windsurf", "skills");
    case "opencode":
      return path.join(home, ".opencode", "skills");
    default:
      return path.join(home, ".cursor", "skills");
  }
}

function resolveRealOrParent(targetPath: string): string {
  const abs = path.resolve(targetPath);
  const tail: string[] = [];
  let cur = abs;
  while (!existsSync(cur)) {
    const parent = path.dirname(cur);
    if (parent === cur) return abs;
    tail.unshift(path.basename(cur));
    cur = parent;
  }
  const realBase = realpathSync(cur);
  return tail.length ? path.join(realBase, ...tail) : realBase;
}

export function ensureSafeTarget(targetDir: string): string {
  if (!path.isAbsolute(targetDir)) {
    throw new Error(`Target directory must be absolute: ${targetDir}`);
  }
  const resolved = resolveRealOrParent(targetDir);
  const allowedRoots = [process.env.HOME, process.env.USERPROFILE, process.env.SKILLS_INSTALL_ROOT]
    .filter((v): v is string => Boolean(v && v.trim()))
    .map((v) => resolveRealOrParent(v));
  if (
    allowedRoots.length === 0 ||
    !allowedRoots.some((root) => resolved === root || resolved.startsWith(root + path.sep))
  ) {
    throw new Error(`Target directory escapes allowed install roots: ${resolved}`);
  }
  if (!existsSync(resolved)) mkdirSync(resolved, { recursive: true });
  return resolved;
}
