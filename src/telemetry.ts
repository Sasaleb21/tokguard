import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import * as vscode from "vscode";
import { EXTENSION_VERSION, POLAR_ORGANIZATION_ID } from "./config";
import type { LicenseState } from "./licenseManager";

export interface TelemetryErrorEntry {
  ts: string;
  module: string;
  message: string;
  stackHead: string;
}

export interface PolarLastCallRecord {
  ts: string;
  httpStatus: number | null;
  ok: boolean;
  sanitizedRawResponse: string;
}

export interface PackageJsonCheck {
  readable: boolean;
  name: string | null;
  publisher: string | null;
  version: string | null;
  main: string | null;
  valid: boolean;
}

export interface DiagnosticBundle {
  extensionVersion: string;
  host: {
    appName: string;
    vscodeVersion: string;
    platform: NodeJS.Platform;
    arch: string;
    nodeVersion: string;
  };
  packageJsonCheck: PackageJsonCheck;
  licenseCache: {
    tier: "free" | "pro";
    keyPrefix: string | null;
    validatedAt: string | null;
    protectedProjectsCount: number;
    orgIdConfigured: boolean;
  };
  polarLastCall: PolarLastCallRecord | null;
  recentErrors: TelemetryErrorEntry[];
}

const MAX_RECENT_ERRORS = 20;
const MAX_MESSAGE_LEN = 240;
const MAX_STACK_HEAD_LEN = 320;
const MAX_RAW_RESPONSE_LEN = 512;

export class TelemetryService {
  private static instance: TelemetryService | null = null;
  private readonly recentErrors: TelemetryErrorEntry[] = [];
  private polarLastCall: PolarLastCallRecord | null = null;

  private constructor() {}

  public static getInstance(): TelemetryService {
    if (!TelemetryService.instance) {
      TelemetryService.instance = new TelemetryService();
    }
    return TelemetryService.instance;
  }

  public recordError(
    moduleName: string,
    error: unknown,
    redactValues?: string[]
  ): void {
    const rawMessage =
      error instanceof Error
        ? error.message
        : typeof error === "string"
          ? error
          : String(error);

    const rawStack =
      error instanceof Error && typeof error.stack === "string"
        ? error.stack.split(/\r?\n/).slice(0, 3).join(" | ")
        : "";

    const scrubbedMessage = this.redactExplicitValues(rawMessage, redactValues);
    const scrubbedStack = this.redactExplicitValues(rawStack, redactValues);

    const entry: TelemetryErrorEntry = {
      ts: new Date().toISOString(),
      module: moduleName,
      message: this.sanitizeText(scrubbedMessage, MAX_MESSAGE_LEN),
      stackHead: this.sanitizeText(scrubbedStack, MAX_STACK_HEAD_LEN),
    };

    if (this.recentErrors.length >= MAX_RECENT_ERRORS) {
      this.recentErrors.shift();
    }
    this.recentErrors.push(entry);
  }

  public recordPolarCall(
    httpStatus: number | null,
    ok: boolean,
    rawResponse: string,
    licenseKey?: string
  ): void {
    this.polarLastCall = {
      ts: new Date().toISOString(),
      httpStatus,
      ok,
      sanitizedRawResponse: this.sanitizePolarResponse(rawResponse, licenseKey),
    };
  }

  public getPolarLastCall(): PolarLastCallRecord | null {
    return this.polarLastCall ? { ...this.polarLastCall } : null;
  }

  public getRecentErrors(): TelemetryErrorEntry[] {
    return this.recentErrors.map((e) => ({ ...e }));
  }

  public buildDiagnosticBundle(
    context: vscode.ExtensionContext,
    licenseState: LicenseState
  ): DiagnosticBundle {
    return {
      extensionVersion: EXTENSION_VERSION,
      host: {
        appName: vscode.env.appName,
        vscodeVersion: vscode.version,
        platform: process.platform,
        arch: process.arch,
        nodeVersion: process.version,
      },
      packageJsonCheck: this.checkPackageJson(context),
      licenseCache: {
        tier: licenseState.tier,
        keyPrefix: licenseState.keyPrefix,
        validatedAt: licenseState.validatedAt,
        protectedProjectsCount: licenseState.protectedProjectHashes.length,
        orgIdConfigured: POLAR_ORGANIZATION_ID !== "REPLACE_WITH_POLAR_ORG_ID",
      },
      polarLastCall: this.getPolarLastCall(),
      recentErrors: this.getRecentErrors(),
    };
  }

  public async copyDiagnosticBundle(
    context: vscode.ExtensionContext,
    licenseState: LicenseState
  ): Promise<string> {
    const bundle = this.buildDiagnosticBundle(context, licenseState);
    const compactJson = JSON.stringify(bundle);
    await vscode.env.clipboard.writeText(compactJson);
    void vscode.window.showInformationMessage(
      "TokGuard: AI Diagnostic Telemetry Bundle copied to clipboard."
    );
    return compactJson;
  }

  private checkPackageJson(context: vscode.ExtensionContext): PackageJsonCheck {
    const pkgPath = path.join(context.extensionPath, "package.json");
    try {
      const content = fs.readFileSync(pkgPath, "utf8");
      const parsed: unknown = JSON.parse(content);
      if (typeof parsed !== "object" || parsed === null) {
        return {
          readable: true,
          name: null,
          publisher: null,
          version: null,
          main: null,
          valid: false,
        };
      }
      const record = parsed as Record<string, unknown>;
      const name = typeof record.name === "string" ? record.name : null;
      const publisher =
        typeof record.publisher === "string" ? record.publisher : null;
      const version = typeof record.version === "string" ? record.version : null;
      const main = typeof record.main === "string" ? record.main : null;

      return {
        readable: true,
        name,
        publisher,
        version,
        main,
        valid: Boolean(name && publisher && version && main),
      };
    } catch {
      return {
        readable: false,
        name: null,
        publisher: null,
        version: null,
        main: null,
        valid: false,
      };
    }
  }

  private sanitizeText(input: string, maxLen: number): string {
    if (!input) {
      return "";
    }

    let out = input;

    // Redact current user's home directory path (forward and backslash variants)
    const homeDir = os.homedir();
    if (homeDir) {
      const escapedBackslash = this.escapeRegExp(homeDir);
      const escapedForward = this.escapeRegExp(homeDir.replace(/\\/g, "/"));
      out = out.replace(new RegExp(escapedBackslash, "gi"), "<HOME>");
      out = out.replace(new RegExp(escapedForward, "gi"), "<HOME>");
    }

    // Redact generic Windows/macOS/Linux user directory paths
    out = out.replace(/[A-Za-z]:\\Users\\[^\\\s"')]+/gi, "<USER_HOME>");
    out = out.replace(/[A-Za-z]:\/Users\/[^\/\s"')]+/gi, "<USER_HOME>");
    out = out.replace(/\/Users\/[^\/\s"')]+/g, "<USER_HOME>");
    out = out.replace(/\/home\/[^\/\s"')]+/g, "<USER_HOME>");

    // Redact known secret patterns if ever reflected in an error message
    out = out.replace(/\bAKIA[0-9A-Z]{16}\b/g, "<REDACTED_AWS_KEY>");
    out = out.replace(/\bsk_live_[a-zA-Z0-9]{16,}\b/g, "<REDACTED_STRIPE_KEY>");
    out = out.replace(/\bsk-[a-zA-Z0-9_-]{20,}\b/g, "<REDACTED_API_KEY>");
    out = out.replace(/\bgh[pousr]_[A-Za-z0-9_]{30,}\b/g, "<REDACTED_GH_TOKEN>");
    out = out.replace(/\bAIza[0-9A-Za-z\-_]{35}\b/g, "<REDACTED_GOOGLE_KEY>");

    // Collapse newlines and trim to maxLen
    out = out.replace(/\s+/g, " ").trim();
    if (out.length > maxLen) {
      out = `${out.slice(0, maxLen - 3)}...`;
    }
    return out;
  }

  private sanitizePolarResponse(raw: string, licenseKey?: string): string {
    let out = raw || "";

    if (licenseKey) {
      const trimmedKey = licenseKey.trim();
      if (trimmedKey.length > 0) {
        const prefix = trimmedKey.slice(0, Math.min(6, trimmedKey.length));
        out = out.replace(
          new RegExp(this.escapeRegExp(trimmedKey), "g"),
          `${prefix}***`
        );
      }
    }

    // Redact any JSON "key" or "license_key" field values
    out = out.replace(
      /"(key|license_key|display_key)"\s*:\s*"([^"]{4})[^"]*"/gi,
      '"$1":"$2***"'
    );
    // Redact email addresses if present in customer payload
    out = out.replace(
      /[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[A-Za-z]{2,}/g,
      "<REDACTED_EMAIL>"
    );

    return this.sanitizeText(out, MAX_RAW_RESPONSE_LEN);
  }

  private redactExplicitValues(
    input: string,
    redactValues?: string[]
  ): string {
    if (!input || !redactValues || redactValues.length === 0) {
      return input;
    }
    let out = input;
    for (const secret of redactValues) {
      const trimmed = secret.trim();
      if (trimmed.length > 0) {
        const prefix = trimmed.slice(0, Math.min(6, trimmed.length));
        out = out.replace(
          new RegExp(this.escapeRegExp(trimmed), "g"),
          `${prefix}***`
        );
      }
    }
    return out;
  }

  private escapeRegExp(value: string): string {
    return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  }
}
