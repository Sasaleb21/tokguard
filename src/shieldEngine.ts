import * as fs from "fs";
import * as path from "path";
import * as vscode from "vscode";
import {
  AGENT_IGNORE_FILES,
  AgentIgnoreFileName,
  POLAR_CHECKOUT_URL,
  SHIELD_BLOCK_END,
  SHIELD_BLOCK_START,
} from "./config";
import { LicenseManager } from "./licenseManager";
import {
  normalizeRelativePath,
  ScannedFile,
  scanSingleFile,
  SecretFinding,
} from "./scanner";
import { TelemetryService } from "./telemetry";

export interface SecretShieldInput {
  sensitiveFiles: ScannedFile[];
  secretFindings: SecretFinding[];
}

export interface ShieldActionResult {
  success: boolean;
  upgradeRequired: boolean;
  reason?: "free_project_limit" | "pro_required" | "nothing_to_shield" | "io_error";
  filesUpdated: AgentIgnoreFileName[];
  entriesAdded: number;
  message: string;
}

export interface RealtimeFirewallCallbacks {
  getWorkspaceRoot: () => string | null;
  onRescanRequested: () => Promise<void>;
  onOpenDashboard: () => void;
  onShieldSinglePath: (workspaceRoot: string, relativePath: string) => Promise<void>;
}

const ARTIFACT_DIRS = new Set(["dist", "build", ".next", "out", "coverage"]);
const IGNORE_FILE_BASENAMES = new Set<string>([
  ...AGENT_IGNORE_FILES,
  ".gitignore",
]);
const ALERT_COOLDOWN_MS = 30_000;

export class ShieldEngine {
  private readonly lastAlertByPath = new Map<string, number>();

  constructor(
    private readonly licenseManager: LicenseManager,
    private readonly telemetry: TelemetryService
  ) {}

  public async shieldSecrets(
    workspaceRoot: string,
    findings: SecretShieldInput
  ): Promise<ShieldActionResult> {
    const patterns = new Set<string>();

    for (const sf of findings.sensitiveFiles) {
      if (sf.shieldStatus === "EXPOSED") {
        patterns.add(normalizeRelativePath(sf.relativePath));
      }
    }

    for (const finding of findings.secretFindings) {
      if (finding.shieldStatus === "EXPOSED") {
        patterns.add(normalizeRelativePath(finding.filePath));
      }
    }

    // Fallback: if all currently listed items are already shielded, ensure existing sensitive paths remain covered
    if (patterns.size === 0) {
      for (const sf of findings.sensitiveFiles) {
        patterns.add(normalizeRelativePath(sf.relativePath));
      }
      for (const finding of findings.secretFindings) {
        patterns.add(normalizeRelativePath(finding.filePath));
      }
    }

    if (patterns.size === 0) {
      return {
        success: true,
        upgradeRequired: false,
        reason: "nothing_to_shield",
        filesUpdated: [],
        entriesAdded: 0,
        message: "No exposed sensitive files or secrets require shielding.",
      };
    }

    const registration =
      await this.licenseManager.registerProtectedProject(workspaceRoot);

    if (!registration.allowed) {
      return {
        success: false,
        upgradeRequired: true,
        reason: "free_project_limit",
        filesUpdated: [],
        entriesAdded: 0,
        message:
          "Free plan allows shielding 1 project. Upgrade to TokGuard PRO Lifetime for unlimited projects.",
      };
    }

    return this.writeManagedEntries(
      workspaceRoot,
      Array.from(patterns),
      "Secret Shield"
    );
  }

  public async shieldSpecificPaths(
    workspaceRoot: string,
    relativePaths: string[]
  ): Promise<ShieldActionResult> {
    const cleaned = relativePaths
      .map((p) => normalizeRelativePath(p))
      .filter((p) => p.length > 0);

    if (cleaned.length === 0) {
      return {
        success: true,
        upgradeRequired: false,
        reason: "nothing_to_shield",
        filesUpdated: [],
        entriesAdded: 0,
        message: "No paths provided to shield.",
      };
    }

    const registration =
      await this.licenseManager.registerProtectedProject(workspaceRoot);

    if (!registration.allowed) {
      return {
        success: false,
        upgradeRequired: true,
        reason: "free_project_limit",
        filesUpdated: [],
        entriesAdded: 0,
        message:
          "Free plan allows shielding 1 project. Upgrade to TokGuard PRO Lifetime for unlimited projects.",
      };
    }

    return this.writeManagedEntries(workspaceRoot, cleaned, "Secret Shield");
  }

  public async applyTokenDiet(
    workspaceRoot: string,
    heavyFiles: ScannedFile[]
  ): Promise<ShieldActionResult> {
    if (!this.licenseManager.canUseTokenDiet()) {
      return {
        success: false,
        upgradeRequired: true,
        reason: "pro_required",
        filesUpdated: [],
        entriesAdded: 0,
        message:
          "1-Click Token Diet is a TokGuard PRO feature. Activate a PRO license to auto-shield all Quota Killers.",
      };
    }

    const patterns = new Set<string>();

    for (const file of heavyFiles) {
      if (!file.isQuotaKiller) {
        continue;
      }
      const normalized = normalizeRelativePath(file.relativePath);
      const segments = normalized.split("/");

      let matchedDirPattern: string | null = null;
      for (let i = 0; i < segments.length - 1; i++) {
        if (ARTIFACT_DIRS.has(segments[i].toLowerCase())) {
          matchedDirPattern = `${segments.slice(0, i + 1).join("/")}/`;
          break;
        }
      }

      if (matchedDirPattern) {
        patterns.add(matchedDirPattern);
      } else {
        patterns.add(normalized);
      }
    }

    if (patterns.size === 0) {
      return {
        success: true,
        upgradeRequired: false,
        reason: "nothing_to_shield",
        filesUpdated: [],
        entriesAdded: 0,
        message: "No Quota Killers detected to exclude.",
      };
    }

    await this.licenseManager.registerProtectedProject(workspaceRoot);

    return this.writeManagedEntries(
      workspaceRoot,
      Array.from(patterns),
      "Token Diet"
    );
  }

  public startRealtimeFirewall(
    callbacks: RealtimeFirewallCallbacks
  ): vscode.Disposable {
    const disposables: vscode.Disposable[] = [];

    const handleFileEvent = async (fileUri: vscode.Uri): Promise<void> => {
      if (fileUri.scheme !== "file") {
        return;
      }

      const workspaceRoot = callbacks.getWorkspaceRoot();
      if (!workspaceRoot) {
        return;
      }

      const relRaw = path.relative(workspaceRoot, fileUri.fsPath);
      if (relRaw.startsWith("..") || path.isAbsolute(relRaw)) {
        return;
      }

      const normalizedRel = normalizeRelativePath(relRaw);
      const baseName = path.posix.basename(normalizedRel);

      // Ignore file updates themselves should trigger a silent rescan to refresh shield statuses
      if (IGNORE_FILE_BASENAMES.has(baseName)) {
        await callbacks.onRescanRequested();
        return;
      }

      // Skip .git or node_modules events
      const topSegment = normalizedRel.split("/")[0];
      if (
        topSegment === ".git" ||
        topSegment === "node_modules" ||
        topSegment === ".hg" ||
        topSegment === ".svn"
      ) {
        return;
      }

      try {
        const result = await scanSingleFile(workspaceRoot, fileUri.fsPath);
        if (!result) {
          return;
        }

        const isExposedSensitive =
          result.file.isSensitiveFile && result.file.shieldStatus === "EXPOSED";
        const exposedInlineCount = result.secretFindings.filter(
          (f) => f.shieldStatus === "EXPOSED"
        ).length;

        if (!isExposedSensitive && exposedInlineCount === 0) {
          return;
        }

        // Immediately refresh status bar & dashboard
        await callbacks.onRescanRequested();

        // Throttle notifications per path to remain non-intrusive
        const now = Date.now();
        const lastAlert = this.lastAlertByPath.get(normalizedRel) ?? 0;
        if (now - lastAlert < ALERT_COOLDOWN_MS) {
          return;
        }
        this.lastAlertByPath.set(normalizedRel, now);

        const detail =
          exposedInlineCount > 0
            ? `${exposedInlineCount} exposed secret${exposedInlineCount === 1 ? "" : "s"} in ${normalizedRel}`
            : `unshielded sensitive file ${normalizedRel}`;

        const canProtect = this.licenseManager.canProtectProject(workspaceRoot);

        if (canProtect) {
          const action = await vscode.window.showWarningMessage(
            `TokGuard Firewall: Detected ${detail}.`,
            "Shield Now",
            "Open Dashboard"
          );
          if (action === "Shield Now") {
            await callbacks.onShieldSinglePath(workspaceRoot, normalizedRel);
          } else if (action === "Open Dashboard") {
            callbacks.onOpenDashboard();
          }
        } else {
          const action = await vscode.window.showWarningMessage(
            `TokGuard Firewall: Detected ${detail}. Multi-project shielding requires PRO.`,
            "Upgrade to PRO",
            "Open Dashboard"
          );
          if (action === "Upgrade to PRO") {
            void vscode.env.openExternal(vscode.Uri.parse(POLAR_CHECKOUT_URL));
          } else if (action === "Open Dashboard") {
            callbacks.onOpenDashboard();
          }
        }
      } catch (error) {
        this.telemetry.recordError("ShieldEngine.realtimeFirewall", error);
      }
    };

    disposables.push(
      vscode.workspace.onDidSaveTextDocument((doc) => {
        void handleFileEvent(doc.uri);
      })
    );

    disposables.push(
      vscode.workspace.onDidCreateFiles((event) => {
        for (const uri of event.files) {
          void handleFileEvent(uri);
        }
      })
    );

    return vscode.Disposable.from(...disposables);
  }

  private async writeManagedEntries(
    workspaceRoot: string,
    newPatterns: string[],
    label: string
  ): Promise<ShieldActionResult> {
    const updatedFiles: AgentIgnoreFileName[] = [];
    let maxEntriesCount = 0;

    try {
      for (const ignoreFileName of AGENT_IGNORE_FILES) {
        const fullPath = path.join(workspaceRoot, ignoreFileName);
        let existingContent = "";
        try {
          existingContent = await fs.promises.readFile(fullPath, "utf8");
        } catch {
          existingContent = "";
        }

        const { nextContent, managedCount } = this.mergeManagedBlock(
          existingContent,
          newPatterns
        );

        await fs.promises.writeFile(fullPath, nextContent, "utf8");
        updatedFiles.push(ignoreFileName);
        if (managedCount > maxEntriesCount) {
          maxEntriesCount = managedCount;
        }
      }

      return {
        success: true,
        upgradeRequired: false,
        filesUpdated: updatedFiles,
        entriesAdded: newPatterns.length,
        message: `${label} applied: updated ${updatedFiles.join(", ")} (${maxEntriesCount} managed rules).`,
      };
    } catch (error) {
      this.telemetry.recordError("ShieldEngine.writeManagedEntries", error);
      return {
        success: false,
        upgradeRequired: false,
        reason: "io_error",
        filesUpdated: updatedFiles,
        entriesAdded: 0,
        message: "Failed to write agent ignore files. Verify workspace write permissions.",
      };
    }
  }

  private mergeManagedBlock(
    existingContent: string,
    newPatterns: string[]
  ): { nextContent: string; managedCount: number } {
    const eol = existingContent.includes("\r\n") ? "\r\n" : "\n";
    const startIdx = existingContent.indexOf(SHIELD_BLOCK_START);
    const endIdx =
      startIdx !== -1
        ? existingContent.indexOf(
            SHIELD_BLOCK_END,
            startIdx + SHIELD_BLOCK_START.length
          )
        : -1;

    const existingManaged = new Set<string>();
    let beforeBlock = existingContent;
    let afterBlock = "";

    if (startIdx !== -1 && endIdx !== -1) {
      beforeBlock = existingContent.slice(0, startIdx);
      afterBlock = existingContent.slice(endIdx + SHIELD_BLOCK_END.length);

      const inside = existingContent.slice(
        startIdx + SHIELD_BLOCK_START.length,
        endIdx
      );
      for (const rawLine of inside.split(/\r?\n/)) {
        const trimmed = rawLine.trim();
        if (trimmed && !trimmed.startsWith("#")) {
          existingManaged.add(trimmed);
        }
      }
    }

    for (const pattern of newPatterns) {
      const clean = pattern.trim();
      if (clean && !clean.startsWith("#")) {
        existingManaged.add(clean);
      }
    }

    const sortedEntries = Array.from(existingManaged).sort((a, b) =>
      a.localeCompare(b)
    );

    const blockLines = [
      SHIELD_BLOCK_START,
      "# Auto-managed by TokGuard. User rules outside this block are preserved.",
      ...sortedEntries,
      SHIELD_BLOCK_END,
    ];
    const blockText = blockLines.join(eol);

    let nextContent: string;
    if (startIdx !== -1 && endIdx !== -1) {
      const normalizedAfter = afterBlock.startsWith("\r\n") || afterBlock.startsWith("\n")
        ? afterBlock
        : afterBlock.length > 0
          ? `${eol}${afterBlock}`
          : eol;
      nextContent = `${beforeBlock}${blockText}${normalizedAfter}`;
    } else if (existingContent.trim().length === 0) {
      nextContent = `${blockText}${eol}`;
    } else {
      const trimmedEnd = existingContent.replace(/[\r\n]+$/, "");
      nextContent = `${trimmedEnd}${eol}${eol}${blockText}${eol}`;
    }

    return {
      nextContent,
      managedCount: sortedEntries.length,
    };
  }
}
