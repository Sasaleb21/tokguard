import * as fs from "fs";
import * as path from "path";
import {
  AGENT_IGNORE_FILES,
  AgentIgnoreFileName,
  CONTEXT_WINDOW_REFERENCE,
  LARGE_DATA_FILE_BYTES,
  LARGE_DATA_FILE_TOKENS,
  MAX_SCANNED_FILES,
  MAX_TEXT_READ_BYTES,
  QUOTA_KILLER_TOKEN_THRESHOLD,
  SHIELD_BLOCK_START,
} from "./config";
import { TelemetryService } from "./telemetry";

export type ShieldStatus = "SHIELDED" | "EXPOSED";

export interface IgnoreCoverage {
  cursorignore: boolean;
  aiignore: boolean;
  geminiignore: boolean;
  gitignore: boolean;
}

export interface IgnoreFileStatus {
  fileName: AgentIgnoreFileName;
  exists: boolean;
  ruleCount: number;
  hasManagedBlock: boolean;
}

export interface ScannedFile {
  relativePath: string;
  sizeBytes: number;
  tokens: number;
  percentageOfWorkspace: number;
  isBinary: boolean;
  isHeavyBinary: boolean;
  isQuotaKiller: boolean;
  quotaKillerReason: string | null;
  isSensitiveFile: boolean;
  sensitiveReason: string | null;
  ignoredBy: IgnoreCoverage;
  shieldStatus: ShieldStatus;
}

export interface SecretFinding {
  filePath: string;
  line: number;
  secretType: string;
  shieldStatus: ShieldStatus;
}

export interface ScanReport {
  workspaceRoot: string;
  workspaceName: string;
  scannedAt: string;
  durationMs: number;
  totalFilesScanned: number;
  truncatedByFileCap: boolean;
  activeTokens: number;
  rawTotalTokens: number;
  shieldedTokens: number;
  contextImpactPercent: number;
  files: ScannedFile[];
  topHeavyFiles: ScannedFile[];
  quotaKillers: ScannedFile[];
  sensitiveFiles: ScannedFile[];
  secretFindings: SecretFinding[];
  exposedSecretsCount: number;
  ignoreFilesStatus: Record<AgentIgnoreFileName, IgnoreFileStatus>;
  activeIgnoreFilesCount: number;
}

interface IgnoreRule {
  negated: boolean;
  dirOnly: boolean;
  regex: RegExp;
}

const SKIP_TRAVERSE_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
]);

const QUOTA_KILLER_DIRS = new Set([
  "dist",
  "build",
  ".next",
  "out",
  "coverage",
]);

const LOCKFILE_NAMES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "composer.lock",
  "cargo.lock",
  "gemfile.lock",
  "poetry.lock",
]);

const DATA_EXTENSIONS = new Set([".csv", ".sql", ".json"]);

const BINARY_EXTENSIONS = new Set([
  ".png",
  ".jpg",
  ".jpeg",
  ".gif",
  ".webp",
  ".bmp",
  ".ico",
  ".tiff",
  ".avif",
  ".pdf",
  ".zip",
  ".tar",
  ".gz",
  ".tgz",
  ".bz2",
  ".xz",
  ".7z",
  ".rar",
  ".vsix",
  ".exe",
  ".dll",
  ".so",
  ".dylib",
  ".bin",
  ".dat",
  ".wasm",
  ".mp3",
  ".mp4",
  ".mov",
  ".avi",
  ".mkv",
  ".wav",
  ".flac",
  ".ogg",
  ".ttf",
  ".otf",
  ".woff",
  ".woff2",
  ".eot",
  ".sqlite",
  ".sqlite3",
  ".db",
  ".class",
  ".jar",
  ".war",
  ".pyc",
  ".pyo",
  ".o",
  ".a",
  ".obj",
  ".lib",
  ".pdb",
  ".psd",
  ".ai",
  ".sketch",
]);

interface SecretPattern {
  type: string;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  {
    type: "AWS Access Key",
    regex: /\bAKIA[0-9A-Z]{16}\b/,
  },
  {
    type: "Stripe Live Key",
    regex: /\bsk_live_[a-zA-Z0-9]{16,}\b/,
  },
  {
    type: "OpenAI / Anthropic API Key",
    regex: /\bsk-[a-zA-Z0-9_-]{20,}\b/,
  },
  {
    type: "GitHub Token",
    regex: /\bgh[pousr]_[A-Za-z0-9_]{30,}\b/,
  },
  {
    type: "Google API Key",
    regex: /\bAIza[0-9A-Za-z\-_]{35}\b/,
  },
  {
    type: "Private Key Header",
    regex: /-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----/,
  },
];

/**
 * Pure TypeScript, zero-dependency token estimator calibrated for source code,
 * camelCase/snake_case identifiers, punctuation, whitespace indentation, and JSON.
 */
export function estimateTokens(content: string, ext = ""): number {
  const len = content.length;
  if (len === 0) {
    return 0;
  }

  let tokens = 0;
  let i = 0;

  while (i < len) {
    const code = content.charCodeAt(i);

    // Whitespace runs (indentation compresses well in BPE tokenizers)
    if (code === 32 || code === 9 || code === 10 || code === 13) {
      let wsStart = i;
      let newlines = 0;
      while (i < len) {
        const c = content.charCodeAt(i);
        if (c === 10) {
          newlines++;
          i++;
        } else if (c === 32 || c === 9 || c === 13) {
          i++;
        } else {
          break;
        }
      }
      const wsLen = i - wsStart;
      if (newlines > 0) {
        // Newlines plus trailing indentation often merge into 1 token per line + indent chunks
        tokens += newlines + Math.floor((wsLen - newlines) / 4);
      } else if (wsLen > 1) {
        tokens += Math.ceil(wsLen / 4);
      }
      // Single space between words typically merges into the following word token
      continue;
    }

    // ASCII letters -> words and camelCase / PascalCase / snake_case identifiers
    if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) {
      let segLen = 1;
      let prevLower = code >= 97 && code <= 122;
      i++;
      while (i < len) {
        const c = content.charCodeAt(i);
        const isUpper = c >= 65 && c <= 90;
        const isLower = c >= 97 && c <= 122;
        if (!isUpper && !isLower) {
          break;
        }
        // Split camelCase boundary (e.g., tokenCount -> token | Count)
        if (prevLower && isUpper) {
          tokens += segLen <= 6 ? 1 : Math.ceil(segLen / 4.2);
          segLen = 1;
        } else {
          segLen++;
        }
        prevLower = isLower;
        i++;
      }
      tokens += segLen <= 6 ? 1 : Math.ceil(segLen / 4.2);
      continue;
    }

    // Digits -> BPE tokenizers typically group up to 3 digits per token
    if (code >= 48 && code <= 57) {
      const numStart = i;
      i++;
      while (i < len) {
        const c = content.charCodeAt(i);
        if (c < 48 || c > 57) {
          break;
        }
        i++;
      }
      tokens += Math.ceil((i - numStart) / 3);
      continue;
    }

    // Underscore separator inside snake_case (often merges with adjacent subword)
    if (code === 95) {
      let run = 1;
      i++;
      while (i < len && content.charCodeAt(i) === 95) {
        run++;
        i++;
      }
      tokens += run > 1 ? Math.ceil(run / 2) : 0.35;
      continue;
    }

    // ASCII punctuation & operators (JSON delimiters, brackets, quotes, operators)
    if (code >= 33 && code <= 126) {
      const punctStart = i;
      i++;
      while (i < len) {
        const c = content.charCodeAt(i);
        const isAlphaNum =
          (c >= 65 && c <= 90) ||
          (c >= 97 && c <= 122) ||
          (c >= 48 && c <= 57) ||
          c === 95;
        if (isAlphaNum || c <= 32 || c > 126) {
          break;
        }
        i++;
      }
      const punctLen = i - punctStart;
      // Pairs like `":`, `",`, `=>`, `===`, `() {` frequently merge into ~1 token per 1.6-2 chars
      tokens += punctLen === 1 ? 0.85 : Math.ceil(punctLen / 1.75);
      continue;
    }

    // Non-ASCII / Unicode (Latin extended vs CJK / astral symbols)
    if (code >= 0x4e00 && code <= 0x9fff) {
      tokens += 1.5;
    } else if (code >= 0xd800 && code <= 0xdfff) {
      tokens += 1.5;
      if (i + 1 < len) {
        i++;
      }
    } else {
      tokens += 0.75;
    }
    i++;
  }

  // Slight calibration adjustment for dense structured formats (JSON/lockfiles)
  const lowerExt = ext.toLowerCase();
  if (lowerExt === ".json" || lowerExt === ".lock" || lowerExt === ".yaml") {
    tokens *= 1.04;
  }

  return Math.max(1, Math.round(tokens));
}

export function normalizeRelativePath(relPath: string): string {
  return relPath.replace(/\\/g, "/").replace(/^\/+/, "");
}

export function detectSensitiveFile(relativePath: string): string | null {
  const normalized = normalizeRelativePath(relativePath);
  const baseName = path.posix.basename(normalized);
  const lowerBase = baseName.toLowerCase();

  // .env and .env.* except safe templates
  if (lowerBase === ".env") {
    return "Environment secret file (.env)";
  }
  if (lowerBase.startsWith(".env.")) {
    if (
      lowerBase === ".env.example" ||
      lowerBase === ".env.sample" ||
      lowerBase === ".env.template"
    ) {
      return null;
    }
    return `Environment secret file (${baseName})`;
  }

  // Private key files & certificates
  if (lowerBase.endsWith(".pem")) {
    return "PEM certificate / private key (*.pem)";
  }
  if (lowerBase.endsWith(".key")) {
    return "Private key file (*.key)";
  }
  if (lowerBase.startsWith("id_rsa") || lowerBase.startsWith("id_ed25519")) {
    return "SSH private key file";
  }

  // Cloud / service credentials
  if (lowerBase.endsWith(".json") && lowerBase.includes("credentials")) {
    return "Credentials JSON file";
  }
  if (
    lowerBase.endsWith(".json") &&
    (lowerBase.includes("serviceaccount") ||
      lowerBase.includes("service_account") ||
      lowerBase.includes("service-account"))
  ) {
    return "Service account JSON file";
  }

  // Generic secrets.* files
  if (lowerBase.startsWith("secrets.")) {
    return `Secrets configuration file (${baseName})`;
  }

  return null;
}

export function detectQuotaKiller(
  relativePath: string,
  sizeBytes: number,
  tokens: number,
  isHeavyBinary: boolean
): string | null {
  if (isHeavyBinary) {
    return "Heavy binary (> 5 MB)";
  }

  const normalized = normalizeRelativePath(relativePath);
  const lowerPath = normalized.toLowerCase();
  const baseName = path.posix.basename(lowerPath);
  const ext = path.posix.extname(baseName);
  const segments = lowerPath.split("/");

  if (LOCKFILE_NAMES.has(baseName)) {
    return "Lockfile";
  }

  if (baseName.endsWith(".min.js") || baseName.endsWith(".min.css")) {
    return "Minified asset";
  }

  if (ext === ".map") {
    return "Source map";
  }

  if (ext === ".log") {
    return "Log file";
  }

  for (let i = 0; i < segments.length - 1; i++) {
    if (QUOTA_KILLER_DIRS.has(segments[i])) {
      return `Build artifact (${segments[i]}/)`;
    }
  }

  if (
    DATA_EXTENSIONS.has(ext) &&
    (tokens >= LARGE_DATA_FILE_TOKENS || sizeBytes >= LARGE_DATA_FILE_BYTES)
  ) {
    return `Large ${ext.slice(1).toUpperCase()} data file`;
  }

  if (tokens > QUOTA_KILLER_TOKEN_THRESHOLD) {
    return "High token weight (> 8k tok)";
  }

  return null;
}

export function scanContentForSecrets(
  relativePath: string,
  content: string,
  shieldStatus: ShieldStatus
): SecretFinding[] {
  const findings: SecretFinding[] = [];
  const lines = content.split(/\r?\n/);

  for (let idx = 0; idx < lines.length; idx++) {
    const line = lines[idx];
    // Skip empty or excessively long minified lines for safety/performance
    if (line.length < 16 || line.length > 8000) {
      continue;
    }

    for (const pattern of SECRET_PATTERNS) {
      if (pattern.regex.test(line)) {
        findings.push({
          filePath: relativePath,
          line: idx + 1,
          secretType: pattern.type,
          shieldStatus,
        });
        // Cap findings per file to prevent flooding on generated fixtures
        if (findings.length >= 25) {
          return findings;
        }
      }
    }
  }

  return findings;
}

export class IgnoreMatcher {
  private readonly rules: IgnoreRule[];

  constructor(rawContent: string) {
    this.rules = IgnoreMatcher.parseRules(rawContent);
  }

  public get ruleCount(): number {
    return this.rules.length;
  }

  public ignores(relativePath: string, isDirectory = false): boolean {
    const normalized = normalizeRelativePath(relativePath);
    let ignored = false;

    for (const rule of this.rules) {
      if (rule.dirOnly && !isDirectory) {
        // A directory rule (e.g. `dist/`) also matches files inside `dist/...`
        if (rule.regex.test(normalized)) {
          ignored = !rule.negated;
        }
        continue;
      }
      if (rule.regex.test(normalized)) {
        ignored = !rule.negated;
      }
    }

    return ignored;
  }

  private static parseRules(content: string): IgnoreRule[] {
    const rules: IgnoreRule[] = [];
    const lines = content.split(/\r?\n/);

    for (const rawLine of lines) {
      const trimmed = rawLine.trim();
      if (!trimmed || trimmed.startsWith("#")) {
        continue;
      }

      let pattern = trimmed;
      let negated = false;
      if (pattern.startsWith("!")) {
        negated = true;
        pattern = pattern.slice(1).trim();
        if (!pattern) {
          continue;
        }
      }

      const dirOnly = pattern.endsWith("/");
      if (dirOnly) {
        pattern = pattern.replace(/\/+$/, "");
      }

      const anchored = pattern.startsWith("/");
      if (anchored) {
        pattern = pattern.replace(/^\/+/, "");
      }

      if (!pattern) {
        continue;
      }

      const hasSlash = pattern.includes("/");
      const regexSource = IgnoreMatcher.globToRegexSource(pattern);

      let fullRegex: string;
      if (anchored || hasSlash) {
        fullRegex = dirOnly
          ? `^${regexSource}/.*$`
          : `^${regexSource}(?:/.*)?$`;
      } else {
        fullRegex = dirOnly
          ? `(?:^|/)${regexSource}/.*$`
          : `(?:^|/)${regexSource}(?:/.*)?$`;
      }

      try {
        rules.push({
          negated,
          dirOnly,
          regex: new RegExp(fullRegex, process.platform === "win32" ? "i" : ""),
        });
      } catch {
        // Skip malformed user ignore patterns safely
      }
    }

    return rules;
  }

  private static globToRegexSource(glob: string): string {
    let out = "";
    let i = 0;
    while (i < glob.length) {
      const ch = glob[i];
      if (ch === "*") {
        if (glob[i + 1] === "*") {
          if (glob[i + 2] === "/") {
            out += "(?:.*/)?";
            i += 3;
          } else {
            out += ".*";
            i += 2;
          }
        } else {
          out += "[^/]*";
          i++;
        }
      } else if (ch === "?") {
        out += "[^/]";
        i++;
      } else if (/[.+^${}()|[\]\\]/.test(ch)) {
        out += `\\${ch}`;
        i++;
      } else {
        out += ch;
        i++;
      }
    }
    return out;
  }
}

export interface WorkspaceIgnoreContext {
  matchers: Record<AgentIgnoreFileName | ".gitignore", IgnoreMatcher | null>;
  status: Record<AgentIgnoreFileName, IgnoreFileStatus>;
  activeAgentIgnoreCount: number;
}

export async function loadWorkspaceIgnoreContext(
  workspaceRoot: string
): Promise<WorkspaceIgnoreContext> {
  const matchers: Record<
    AgentIgnoreFileName | ".gitignore",
    IgnoreMatcher | null
  > = {
    ".cursorignore": null,
    ".aiignore": null,
    ".geminiignore": null,
    ".gitignore": null,
  };

  const status = {} as Record<AgentIgnoreFileName, IgnoreFileStatus>;
  let activeAgentIgnoreCount = 0;

  const filesToRead: Array<AgentIgnoreFileName | ".gitignore"> = [
    ...AGENT_IGNORE_FILES,
    ".gitignore",
  ];

  for (const fileName of filesToRead) {
    const fullPath = path.join(workspaceRoot, fileName);
    let content: string | null = null;
    try {
      content = await fs.promises.readFile(fullPath, "utf8");
    } catch {
      content = null;
    }

    const matcher = content !== null ? new IgnoreMatcher(content) : null;
    matchers[fileName] = matcher;

    if (fileName !== ".gitignore") {
      const exists = content !== null;
      const ruleCount = matcher ? matcher.ruleCount : 0;
      const hasManagedBlock =
        content !== null && content.includes(SHIELD_BLOCK_START);
      status[fileName] = {
        fileName,
        exists,
        ruleCount,
        hasManagedBlock,
      };
      if (exists && ruleCount > 0) {
        activeAgentIgnoreCount++;
      }
    }
  }

  return {
    matchers,
    status,
    activeAgentIgnoreCount,
  };
}

export function evaluateIgnoreCoverage(
  relativePath: string,
  ctx: WorkspaceIgnoreContext
): { ignoredBy: IgnoreCoverage; shieldStatus: ShieldStatus } {
  const cursorignore =
    ctx.matchers[".cursorignore"]?.ignores(relativePath) ?? false;
  const aiignore = ctx.matchers[".aiignore"]?.ignores(relativePath) ?? false;
  const geminiignore =
    ctx.matchers[".geminiignore"]?.ignores(relativePath) ?? false;
  const gitignore = ctx.matchers[".gitignore"]?.ignores(relativePath) ?? false;

  const shieldStatus: ShieldStatus =
    cursorignore && aiignore && geminiignore ? "SHIELDED" : "EXPOSED";

  return {
    ignoredBy: {
      cursorignore,
      aiignore,
      geminiignore,
      gitignore,
    },
    shieldStatus,
  };
}

function bufferLooksBinary(buf: Buffer): boolean {
  const checkLen = Math.min(buf.length, 4096);
  for (let i = 0; i < checkLen; i++) {
    if (buf[i] === 0) {
      return true;
    }
  }
  return false;
}

async function readSampleBuffer(
  filePath: string,
  sampleBytes: number
): Promise<Buffer> {
  const handle = await fs.promises.open(filePath, "r");
  try {
    const buf = Buffer.alloc(sampleBytes);
    const { bytesRead } = await handle.read(buf, 0, sampleBytes, 0);
    return buf.subarray(0, bytesRead);
  } finally {
    await handle.close();
  }
}

export interface SingleFileScanResult {
  file: ScannedFile;
  secretFindings: SecretFinding[];
}

export async function scanSingleFile(
  workspaceRoot: string,
  absoluteFilePath: string,
  ignoreContext?: WorkspaceIgnoreContext
): Promise<SingleFileScanResult | null> {
  const relRaw = path.relative(workspaceRoot, absoluteFilePath);
  if (relRaw.startsWith("..") || path.isAbsolute(relRaw)) {
    return null;
  }

  const relativePath = normalizeRelativePath(relRaw);
  const ctx = ignoreContext ?? (await loadWorkspaceIgnoreContext(workspaceRoot));

  let stat: fs.Stats;
  try {
    stat = await fs.promises.stat(absoluteFilePath);
  } catch {
    return null;
  }

  if (!stat.isFile()) {
    return null;
  }

  const ext = path.extname(relativePath).toLowerCase();
  const { ignoredBy, shieldStatus } = evaluateIgnoreCoverage(relativePath, ctx);
  const sensitiveReason = detectSensitiveFile(relativePath);
  const isSensitiveFile = sensitiveReason !== null;

  let isBinary = BINARY_EXTENSIONS.has(ext);
  let isHeavyBinary = false;
  let tokens = 0;
  let secretFindings: SecretFinding[] = [];

  if (isBinary) {
    if (stat.size > MAX_TEXT_READ_BYTES) {
      isHeavyBinary = true;
    }
  } else if (stat.size > MAX_TEXT_READ_BYTES) {
    // Cap large files (> 5 MB) without loading them entirely into RAM
    const sample = await readSampleBuffer(absoluteFilePath, 65536);
    if (bufferLooksBinary(sample)) {
      isBinary = true;
      isHeavyBinary = true;
    } else {
      const sampleText = sample.toString("utf8");
      const sampleTokens = estimateTokens(sampleText, ext);
      const scale = sample.length > 0 ? stat.size / sample.length : 1;
      tokens = Math.round(sampleTokens * scale);
      secretFindings = scanContentForSecrets(
        relativePath,
        sampleText,
        shieldStatus
      );
    }
  } else if (stat.size > 0) {
    const rawBuf = await fs.promises.readFile(absoluteFilePath);
    if (bufferLooksBinary(rawBuf)) {
      isBinary = true;
    } else {
      const content = rawBuf.toString("utf8");
      tokens = estimateTokens(content, ext);
      secretFindings = scanContentForSecrets(
        relativePath,
        content,
        shieldStatus
      );
    }
  }

  const quotaKillerReason = detectQuotaKiller(
    relativePath,
    stat.size,
    tokens,
    isHeavyBinary
  );

  const file: ScannedFile = {
    relativePath,
    sizeBytes: stat.size,
    tokens,
    percentageOfWorkspace: 0,
    isBinary,
    isHeavyBinary,
    isQuotaKiller: quotaKillerReason !== null,
    quotaKillerReason,
    isSensitiveFile,
    sensitiveReason,
    ignoredBy,
    shieldStatus,
  };

  return { file, secretFindings };
}

export async function scanWorkspace(
  workspaceRoot: string,
  telemetry: TelemetryService
): Promise<ScanReport> {
  const startedAt = Date.now();
  const ignoreContext = await loadWorkspaceIgnoreContext(workspaceRoot);
  const files: ScannedFile[] = [];
  const secretFindings: SecretFinding[] = [];
  let truncatedByFileCap = false;
  let processedSinceYield = 0;

  const queue: string[] = [workspaceRoot];

  while (queue.length > 0) {
    const currentDir = queue.pop();
    if (!currentDir) {
      break;
    }

    let entries: fs.Dirent[];
    try {
      entries = await fs.promises.readdir(currentDir, { withFileTypes: true });
    } catch (error) {
      telemetry.recordError("Scanner.readdir", error);
      continue;
    }

    for (const entry of entries) {
      if (files.length >= MAX_SCANNED_FILES) {
        truncatedByFileCap = true;
        break;
      }

      if (entry.isSymbolicLink()) {
        continue;
      }

      const fullPath = path.join(currentDir, entry.name);

      if (entry.isDirectory()) {
        if (SKIP_TRAVERSE_DIRS.has(entry.name)) {
          continue;
        }
        queue.push(fullPath);
        continue;
      }

      if (!entry.isFile()) {
        continue;
      }

      try {
        const result = await scanSingleFile(
          workspaceRoot,
          fullPath,
          ignoreContext
        );
        if (result) {
          files.push(result.file);
          if (result.secretFindings.length > 0) {
            secretFindings.push(...result.secretFindings);
          }
        }
      } catch (error) {
        telemetry.recordError("Scanner.scanSingleFile", error);
      }

      processedSinceYield++;
      if (processedSinceYield >= 40) {
        processedSinceYield = 0;
        await new Promise<void>((resolve) => setImmediate(resolve));
      }
    }

    if (truncatedByFileCap) {
      break;
    }
  }

  let rawTotalTokens = 0;
  let activeTokens = 0;
  let shieldedTokens = 0;

  for (const file of files) {
    rawTotalTokens += file.tokens;
    if (file.shieldStatus === "SHIELDED") {
      shieldedTokens += file.tokens;
    } else {
      activeTokens += file.tokens;
    }
  }

  for (const file of files) {
    file.percentageOfWorkspace =
      rawTotalTokens > 0
        ? Number(((file.tokens / rawTotalTokens) * 100).toFixed(2))
        : 0;
  }

  const sortedByWeight = [...files].sort((a, b) => {
    if (b.tokens !== a.tokens) {
      return b.tokens - a.tokens;
    }
    return b.sizeBytes - a.sizeBytes;
  });

  const topHeavyFiles = sortedByWeight
    .filter((f) => f.tokens > 0 || f.isHeavyBinary || f.isQuotaKiller)
    .slice(0, 15);

  const quotaKillers = sortedByWeight.filter((f) => f.isQuotaKiller);
  const sensitiveFiles = files
    .filter((f) => f.isSensitiveFile)
    .sort((a, b) => a.relativePath.localeCompare(b.relativePath));

  const exposedSensitiveCount = sensitiveFiles.filter(
    (f) => f.shieldStatus === "EXPOSED"
  ).length;
  const exposedInlineSecretsCount = secretFindings.filter(
    (f) => f.shieldStatus === "EXPOSED"
  ).length;
  const exposedSecretsCount = exposedSensitiveCount + exposedInlineSecretsCount;

  const contextImpactPercent = Number(
    ((activeTokens / CONTEXT_WINDOW_REFERENCE) * 100).toFixed(1)
  );

  return {
    workspaceRoot,
    workspaceName: path.basename(workspaceRoot) || "Workspace",
    scannedAt: new Date().toISOString(),
    durationMs: Date.now() - startedAt,
    totalFilesScanned: files.length,
    truncatedByFileCap,
    activeTokens,
    rawTotalTokens,
    shieldedTokens,
    contextImpactPercent,
    files,
    topHeavyFiles,
    quotaKillers,
    sensitiveFiles,
    secretFindings,
    exposedSecretsCount,
    ignoreFilesStatus: ignoreContext.status,
    activeIgnoreFilesCount: ignoreContext.activeAgentIgnoreCount,
  };
}
