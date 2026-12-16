import * as crypto from "crypto";
import * as path from "path";
import * as vscode from "vscode";
import {
  FREE_PROTECTED_PROJECT_LIMIT,
  LICENSE_STATE_KEY,
  POLAR_ORGANIZATION_ID,
  POLAR_VALIDATE_URL,
} from "./config";
import { TelemetryService } from "./telemetry";

export type LicenseTier = "free" | "pro";

export interface LicenseState {
  tier: LicenseTier;
  keyPrefix: string | null;
  validatedAt: string | null;
  protectedProjectHashes: string[];
}

export interface LicenseActivationResult {
  success: boolean;
  message: string;
  tier: LicenseTier;
}

export interface ProjectRegistrationResult {
  allowed: boolean;
  alreadyRegistered: boolean;
  projectHash: string;
}

const DEFAULT_LICENSE_STATE: LicenseState = {
  tier: "free",
  keyPrefix: null,
  validatedAt: null,
  protectedProjectHashes: [],
};

export class LicenseManager implements vscode.Disposable {
  private readonly onDidChangeEmitter = new vscode.EventEmitter<LicenseState>();
  public readonly onDidChange = this.onDidChangeEmitter.event;

  constructor(
    private readonly context: vscode.ExtensionContext,
    private readonly telemetry: TelemetryService
  ) {}

  public getState(): LicenseState {
    const stored =
      this.context.globalState.get<Partial<LicenseState>>(LICENSE_STATE_KEY);

    if (!stored || typeof stored !== "object") {
      return {
        ...DEFAULT_LICENSE_STATE,
        protectedProjectHashes: [],
      };
    }

    const tier: LicenseTier = stored.tier === "pro" ? "pro" : "free";
    const keyPrefix =
      typeof stored.keyPrefix === "string" ? stored.keyPrefix : null;
    const validatedAt =
      typeof stored.validatedAt === "string" ? stored.validatedAt : null;
    const protectedProjectHashes = Array.isArray(stored.protectedProjectHashes)
      ? stored.protectedProjectHashes.filter(
          (item): item is string => typeof item === "string" && item.length > 0
        )
      : [];

    return {
      tier,
      keyPrefix,
      validatedAt,
      protectedProjectHashes,
    };
  }

  public isPro(): boolean {
    return this.getState().tier === "pro";
  }

  public canUseTokenDiet(): boolean {
    return this.isPro();
  }

  public computeProjectHash(workspacePath: string): string {
    const resolved = path.resolve(workspacePath);
    const normalized =
      process.platform === "win32" ? resolved.toLowerCase() : resolved;
    return crypto.createHash("sha256").update(normalized).digest("hex");
  }

  public canProtectProject(workspacePath: string): boolean {
    const state = this.getState();
    if (state.tier === "pro") {
      return true;
    }
    const projectHash = this.computeProjectHash(workspacePath);
    if (state.protectedProjectHashes.includes(projectHash)) {
      return true;
    }
    return state.protectedProjectHashes.length < FREE_PROTECTED_PROJECT_LIMIT;
  }

  public isProjectProtected(workspacePath: string): boolean {
    const state = this.getState();
    if (state.tier === "pro") {
      return true;
    }
    const projectHash = this.computeProjectHash(workspacePath);
    return state.protectedProjectHashes.includes(projectHash);
  }

  public async registerProtectedProject(
    workspacePath: string
  ): Promise<ProjectRegistrationResult> {
    const state = this.getState();
    const projectHash = this.computeProjectHash(workspacePath);

    if (state.protectedProjectHashes.includes(projectHash)) {
      return { allowed: true, alreadyRegistered: true, projectHash };
    }

    if (
      state.tier !== "pro" &&
      state.protectedProjectHashes.length >= FREE_PROTECTED_PROJECT_LIMIT
    ) {
      return { allowed: false, alreadyRegistered: false, projectHash };
    }

    const updated: LicenseState = {
      ...state,
      protectedProjectHashes: [...state.protectedProjectHashes, projectHash],
    };
    await this.saveState(updated);
    return { allowed: true, alreadyRegistered: false, projectHash };
  }

  public async validateAndActivate(
    licenseKey: string
  ): Promise<LicenseActivationResult> {
    const trimmedKey = licenseKey.trim();
    const currentState = this.getState();

    if (!trimmedKey) {
      return {
        success: false,
        message: "Please enter a Polar.sh license key.",
        tier: currentState.tier,
      };
    }

    const controller = new AbortController();
    const timeoutHandle = setTimeout(() => controller.abort(), 15000);

    try {
      const response = await fetch(POLAR_VALIDATE_URL, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          key: trimmedKey,
          organization_id: POLAR_ORGANIZATION_ID,
        }),
        signal: controller.signal,
      });

      const rawText = await response.text();
      this.telemetry.recordPolarCall(
        response.status,
        response.ok,
        rawText,
        trimmedKey
      );

      let parsed: Record<string, unknown> | null = null;
      try {
        const jsonVal: unknown = JSON.parse(rawText);
        if (typeof jsonVal === "object" && jsonVal !== null) {
          parsed = jsonVal as Record<string, unknown>;
        }
      } catch {
        parsed = null;
      }

      if (response.ok && parsed && parsed.status === "granted") {
        const keyPrefix = this.buildKeyPrefix(trimmedKey);
        const updated: LicenseState = {
          ...currentState,
          tier: "pro",
          keyPrefix,
          validatedAt: new Date().toISOString(),
        };
        await this.saveState(updated);
        return {
          success: true,
          message: "TokGuard PRO Lifetime license activated successfully.",
          tier: "pro",
        };
      }

      const apiDetail = this.extractApiErrorDetail(parsed, response.status);
      return {
        success: false,
        message: apiDetail,
        tier: currentState.tier,
      };
    } catch (error) {
      const isAbort =
        error instanceof Error && error.name === "AbortError";
      const errMessage = isAbort
        ? "License validation request timed out."
        : error instanceof Error
          ? error.message
          : String(error);

      this.telemetry.recordPolarCall(null, false, errMessage, trimmedKey);
      this.telemetry.recordError("LicenseManager.validateAndActivate", error, [
        trimmedKey,
      ]);

      return {
        success: false,
        message: isAbort
          ? "License server timed out. Please verify your internet connection and try again."
          : "Unable to reach Polar.sh license server. Please check your network connection.",
        tier: currentState.tier,
      };
    } finally {
      clearTimeout(timeoutHandle);
    }
  }

  private buildKeyPrefix(trimmedKey: string): string {
    if (trimmedKey.length <= 6) {
      return `${trimmedKey.slice(0, Math.min(3, trimmedKey.length))}***`;
    }
    const prefixLen = Math.min(8, Math.floor(trimmedKey.length / 2));
    return `${trimmedKey.slice(0, prefixLen)}...`;
  }

  private extractApiErrorDetail(
    parsed: Record<string, unknown> | null,
    httpStatus: number
  ): string {
    if (parsed) {
      if (typeof parsed.status === "string" && parsed.status !== "granted") {
        return `License key is not active (status: ${parsed.status}).`;
      }
      if (typeof parsed.detail === "string" && parsed.detail.length > 0) {
        return `Validation rejected (HTTP ${httpStatus}): ${parsed.detail}`;
      }
      if (Array.isArray(parsed.detail) && parsed.detail.length > 0) {
        const messages = parsed.detail
          .map((item) => {
            if (typeof item === "string") {
              return item;
            }
            if (
              typeof item === "object" &&
              item !== null &&
              typeof (item as Record<string, unknown>).msg === "string"
            ) {
              return (item as Record<string, unknown>).msg as string;
            }
            return null;
          })
          .filter((msg): msg is string => Boolean(msg));
        if (messages.length > 0) {
          return `Validation rejected (HTTP ${httpStatus}): ${messages.join("; ")}`;
        }
      }
      if (typeof parsed.error === "string" && parsed.error.length > 0) {
        return `Validation rejected (HTTP ${httpStatus}): ${parsed.error}`;
      }
    }

    if (httpStatus === 404) {
      return "License key not found (HTTP 404). Check your Polar.sh key and try again.";
    }
    if (httpStatus === 422) {
      return "Invalid license key payload (HTTP 422). Verify the key format and try again.";
    }
    if (httpStatus >= 500) {
      return `Polar.sh license server error (HTTP ${httpStatus}). Please retry in a moment.`;
    }
    return `License validation failed (HTTP ${httpStatus}). Verify your key and try again.`;
  }

  private async saveState(state: LicenseState): Promise<void> {
    await this.context.globalState.update(LICENSE_STATE_KEY, state);
    this.onDidChangeEmitter.fire(state);
  }

  public dispose(): void {
    this.onDidChangeEmitter.dispose();
  }
}
