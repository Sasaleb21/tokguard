import * as crypto from "crypto";
import * as path from "path";
import * as vscode from "vscode";
import {
  AGENT_IGNORE_FILES,
  CONTEXT_WINDOW_REFERENCE,
  EXTENSION_VERSION,
  POLAR_CHECKOUT_URL,
} from "./config";
import { LicenseManager, LicenseState } from "./licenseManager";
import { ScanReport } from "./scanner";
import { ShieldEngine } from "./shieldEngine";
import { TelemetryService } from "./telemetry";

export interface DashboardHandlers {
  onRescan: () => Promise<ScanReport | null>;
  onCopyTelemetry: () => Promise<void>;
}

interface DashboardPayload {
  report: ScanReport | null;
  license: LicenseState;
  version: string;
  contextReference: number;
  projectCanBeShielded: boolean;
  scanning: boolean;
  notice?: {
    kind: "success" | "warning" | "error" | "info";
    text: string;
    scope?: "global" | "license";
    showUpgradeCta?: boolean;
  };
}

interface WebviewIncomingMessage {
  type:
    | "ready"
    | "rescan"
    | "shieldSecrets"
    | "applyTokenDiet"
    | "activateLicense"
    | "openCheckout"
    | "copyTelemetry"
    | "openFile";
  key?: string;
  relativePath?: string;
  line?: number;
}

export class TokGuardDashboardPanel {
  private static currentPanel: TokGuardDashboardPanel | null = null;
  private readonly panel: vscode.WebviewPanel;
  private readonly disposables: vscode.Disposable[] = [];
  private latestReport: ScanReport | null = null;
  private isScanning = false;

  private constructor(
    panel: vscode.WebviewPanel,
    private readonly licenseManager: LicenseManager,
    private readonly shieldEngine: ShieldEngine,
    private readonly telemetry: TelemetryService,
    private readonly handlers: DashboardHandlers
  ) {
    this.panel = panel;
    this.panel.webview.html = this.buildHtml();

    this.panel.onDidDispose(() => this.dispose(), null, this.disposables);

    this.panel.webview.onDidReceiveMessage(
      (msg: WebviewIncomingMessage) => {
        void this.handleMessage(msg);
      },
      null,
      this.disposables
    );
  }

  public static createOrShow(
    licenseManager: LicenseManager,
    shieldEngine: ShieldEngine,
    telemetry: TelemetryService,
    handlers: DashboardHandlers,
    initialReport: ScanReport | null
  ): TokGuardDashboardPanel {
    const column = vscode.window.activeTextEditor
      ? vscode.window.activeTextEditor.viewColumn
      : vscode.ViewColumn.One;

    if (TokGuardDashboardPanel.currentPanel) {
      TokGuardDashboardPanel.currentPanel.panel.reveal(column);
      TokGuardDashboardPanel.currentPanel.updateState(initialReport, false);
      return TokGuardDashboardPanel.currentPanel;
    }

    const panel = vscode.window.createWebviewPanel(
      "tokguardDashboard",
      "TokGuard Dashboard",
      column ?? vscode.ViewColumn.One,
      {
        enableScripts: true,
        retainContextWhenHidden: true,
        localResourceRoots: [],
      }
    );

    const instance = new TokGuardDashboardPanel(
      panel,
      licenseManager,
      shieldEngine,
      telemetry,
      handlers
    );
    TokGuardDashboardPanel.currentPanel = instance;
    instance.latestReport = initialReport;
    return instance;
  }

  public static updateIfOpen(
    report: ScanReport | null,
    scanning = false,
    notice?: DashboardPayload["notice"]
  ): void {
    if (TokGuardDashboardPanel.currentPanel) {
      TokGuardDashboardPanel.currentPanel.updateState(report, scanning, notice);
    }
  }

  public static disposeCurrent(): void {
    if (TokGuardDashboardPanel.currentPanel) {
      TokGuardDashboardPanel.currentPanel.panel.dispose();
    }
  }

  public updateState(
    report: ScanReport | null,
    scanning = false,
    notice?: DashboardPayload["notice"]
  ): void {
    this.latestReport = report;
    this.isScanning = scanning;
    const license = this.licenseManager.getState();
    const projectCanBeShielded = report
      ? this.licenseManager.canProtectProject(report.workspaceRoot)
      : true;

    const payload: DashboardPayload = {
      report,
      license,
      version: EXTENSION_VERSION,
      contextReference: CONTEXT_WINDOW_REFERENCE,
      projectCanBeShielded,
      scanning: this.isScanning,
      notice,
    };

    void this.panel.webview.postMessage({
      type: "stateUpdate",
      payload,
    });
  }

  private async handleMessage(msg: WebviewIncomingMessage): Promise<void> {
    try {
      switch (msg.type) {
        case "ready": {
          this.updateState(this.latestReport, this.isScanning);
          break;
        }
        case "rescan": {
          this.updateState(this.latestReport, true);
          const report = await this.handlers.onRescan();
          this.updateState(report, false, {
            kind: "info",
            text: report
              ? `Scan complete (${report.totalFilesScanned} files in ${report.durationMs} ms).`
              : "No active workspace folder found.",
          });
          break;
        }
        case "shieldSecrets": {
          if (!this.latestReport) {
            this.updateState(null, false, {
              kind: "warning",
              text: "Open a workspace folder before applying Secret Shield.",
            });
            return;
          }
          const result = await this.shieldEngine.shieldSecrets(
            this.latestReport.workspaceRoot,
            {
              sensitiveFiles: this.latestReport.sensitiveFiles,
              secretFindings: this.latestReport.secretFindings,
            }
          );
          if (result.upgradeRequired) {
            this.updateState(this.latestReport, false, {
              kind: "warning",
              text: result.message,
              showUpgradeCta: true,
            });
            this.promptNativeUpgradeNotification(result.message);
            return;
          }
          const updatedReport = await this.handlers.onRescan();
          this.updateState(updatedReport, false, {
            kind: result.success ? "success" : "error",
            text: result.message,
          });
          break;
        }
        case "applyTokenDiet": {
          if (!this.latestReport) {
            this.updateState(null, false, {
              kind: "warning",
              text: "Open a workspace folder before running Token Diet.",
            });
            return;
          }
          const result = await this.shieldEngine.applyTokenDiet(
            this.latestReport.workspaceRoot,
            this.latestReport.quotaKillers
          );
          if (result.upgradeRequired) {
            this.updateState(this.latestReport, false, {
              kind: "warning",
              text: result.message,
              showUpgradeCta: true,
            });
            this.promptNativeUpgradeNotification(result.message);
            return;
          }
          const updatedReport = await this.handlers.onRescan();
          this.updateState(updatedReport, false, {
            kind: result.success ? "success" : "error",
            text: result.message,
          });
          break;
        }
        case "activateLicense": {
          const key = typeof msg.key === "string" ? msg.key : "";
          const activation = await this.licenseManager.validateAndActivate(key);
          this.updateState(this.latestReport, false, {
            kind: activation.success ? "success" : "error",
            text: activation.message,
            scope: "license",
          });
          break;
        }
        case "openCheckout": {
          void vscode.env.openExternal(vscode.Uri.parse(POLAR_CHECKOUT_URL));
          break;
        }
        case "copyTelemetry": {
          await this.handlers.onCopyTelemetry();
          this.updateState(this.latestReport, false, {
            kind: "success",
            text: "AI Diagnostic Telemetry Bundle copied to clipboard.",
          });
          break;
        }
        case "openFile": {
          if (this.latestReport && typeof msg.relativePath === "string") {
            const targetPath = path.resolve(
              this.latestReport.workspaceRoot,
              msg.relativePath
            );
            const relCheck = path.relative(
              this.latestReport.workspaceRoot,
              targetPath
            );
            if (!relCheck.startsWith("..") && !path.isAbsolute(relCheck)) {
              const doc = await vscode.workspace.openTextDocument(
                vscode.Uri.file(targetPath)
              );
              const editor = await vscode.window.showTextDocument(doc, {
                preview: true,
              });
              if (typeof msg.line === "number" && msg.line > 0) {
                const lineIdx = Math.min(msg.line - 1, doc.lineCount - 1);
                const pos = new vscode.Position(lineIdx, 0);
                editor.selection = new vscode.Selection(pos, pos);
                editor.revealRange(
                  new vscode.Range(pos, pos),
                  vscode.TextEditorRevealType.InCenter
                );
              }
            }
          }
          break;
        }
      }
    } catch (error) {
      this.telemetry.recordError("WebviewPanel.handleMessage", error);
      this.updateState(this.latestReport, false, {
        kind: "error",
        text: "An unexpected error occurred. Copy the diagnostic telemetry bundle for details.",
      });
    }
  }

  private promptNativeUpgradeNotification(message: string): void {
    void vscode.window
      .showInformationMessage(message, "Unlock PRO ($29)")
      .then((selection) => {
        if (selection === "Unlock PRO ($29)") {
          void vscode.env.openExternal(vscode.Uri.parse(POLAR_CHECKOUT_URL));
        }
      });
  }

  private buildHtml(): string {
    const nonce = crypto.randomBytes(16).toString("base64");
    const ignoreFilesJson = JSON.stringify(AGENT_IGNORE_FILES);

    return `<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'nonce-${nonce}'; script-src 'nonce-${nonce}';" />
  <title>TokGuard Dashboard</title>
  <style nonce="${nonce}">
    :root {
      --bg: #0D0D0D;
      --surface: #141414;
      --surface-hover: #1A1A1A;
      --border: #262626;
      --text: #F5F5F5;
      --text-secondary: #A3A3A3;
      --text-muted: #737373;
      --green: #10B981;
      --green-dim: rgba(16, 185, 129, 0.12);
      --amber: #F59E0B;
      --amber-dim: rgba(245, 158, 11, 0.12);
      --red: #EF4444;
      --red-dim: rgba(239, 68, 68, 0.12);
      --font-sans: -apple-system, BlinkMacSystemFont, "Segoe UI", Inter, Roboto, Helvetica, Arial, sans-serif;
      --font-mono: ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", monospace;
    }

    * {
      box-sizing: border-box;
      margin: 0;
      padding: 0;
    }

    body {
      background-color: var(--bg);
      color: var(--text);
      font-family: var(--font-sans);
      font-size: 13px;
      line-height: 1.5;
      padding: 24px;
      -webkit-font-smoothing: antialiased;
    }

    .container {
      max-width: 1040px;
      margin: 0 auto;
      display: flex;
      flex-direction: column;
      gap: 20px;
    }

    /* Header */
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding-bottom: 16px;
      border-bottom: 1px solid var(--border);
      gap: 12px;
      flex-wrap: wrap;
    }

    .brand {
      display: flex;
      align-items: center;
      gap: 12px;
    }

    .brand-mark {
      width: 28px;
      height: 28px;
      border: 1px solid var(--border);
      border-radius: 6px;
      background: var(--surface);
      display: flex;
      align-items: center;
      justify-content: center;
    }

    .brand-title {
      font-size: 18px;
      font-weight: 600;
      letter-spacing: -0.02em;
      color: var(--text);
    }

    .workspace-label {
      font-size: 12px;
      color: var(--text-muted);
      font-family: var(--font-mono);
    }

    .badge {
      display: inline-flex;
      align-items: center;
      padding: 2px 8px;
      border-radius: 4px;
      font-size: 11px;
      font-weight: 600;
      letter-spacing: 0.04em;
      text-transform: uppercase;
      border: 1px solid var(--border);
    }

    .badge-free {
      color: var(--text-secondary);
      background: var(--surface);
    }

    .badge-pro {
      color: var(--green);
      background: var(--green-dim);
      border-color: rgba(16, 185, 129, 0.35);
    }

    .badge-shielded {
      color: var(--green);
      background: var(--green-dim);
      border-color: rgba(16, 185, 129, 0.3);
    }

    .badge-exposed {
      color: var(--red);
      background: var(--red-dim);
      border-color: rgba(239, 68, 68, 0.35);
    }

    .badge-warn {
      color: var(--amber);
      background: var(--amber-dim);
      border-color: rgba(245, 158, 11, 0.35);
    }

    /* Buttons */
    .btn {
      display: inline-flex;
      align-items: center;
      justify-content: center;
      gap: 6px;
      padding: 7px 14px;
      border-radius: 6px;
      font-size: 12px;
      font-weight: 500;
      font-family: var(--font-sans);
      cursor: pointer;
      border: 1px solid var(--border);
      background: var(--surface);
      color: var(--text);
      transition: background-color 0.12s ease, border-color 0.12s ease;
    }

    .btn:hover:not(:disabled) {
      background: var(--surface-hover);
      border-color: #3A3A3A;
    }

    .btn:disabled {
      opacity: 0.5;
      cursor: not-allowed;
    }

    .btn-primary {
      background: var(--green);
      border-color: var(--green);
      color: #04150E;
      font-weight: 600;
    }

    .btn-primary:hover:not(:disabled) {
      background: #0EA472;
      border-color: #0EA472;
    }

    .btn-danger {
      background: var(--red-dim);
      border-color: rgba(239, 68, 68, 0.4);
      color: #FCA5A5;
    }

    .btn-danger:hover:not(:disabled) {
      background: rgba(239, 68, 68, 0.22);
      border-color: var(--red);
    }

    .btn-ghost {
      background: transparent;
      border-color: transparent;
      color: var(--text-muted);
      padding: 5px 10px;
      font-size: 11px;
    }

    .btn-ghost:hover:not(:disabled) {
      color: var(--text-secondary);
      background: var(--surface);
      border-color: var(--border);
    }

    /* Notice Banner */
    .notice {
      display: none;
      padding: 10px 14px;
      border-radius: 6px;
      border: 1px solid var(--border);
      background: var(--surface);
      font-size: 12px;
    }

    .notice.visible {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      flex-wrap: wrap;
    }

    .notice-text {
      flex: 1;
      min-width: 200px;
    }

    .notice.success {
      border-color: rgba(16, 185, 129, 0.4);
      background: var(--green-dim);
      color: #A7F3D0;
    }

    .notice.warning {
      border-color: rgba(245, 158, 11, 0.4);
      background: var(--amber-dim);
      color: #FDE68A;
    }

    .notice.error {
      border-color: rgba(239, 68, 68, 0.4);
      background: var(--red-dim);
      color: #FECACA;
    }

    .notice.info {
      border-color: var(--border);
      color: var(--text-secondary);
    }

    /* KPI Grid */
    .kpi-grid {
      display: grid;
      grid-template-columns: repeat(4, minmax(0, 1fr));
      gap: 12px;
    }

    @media (max-width: 780px) {
      .kpi-grid {
        grid-template-columns: repeat(2, minmax(0, 1fr));
      }
    }

    .kpi-card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      padding: 16px;
      display: flex;
      flex-direction: column;
      gap: 6px;
    }

    .kpi-label {
      font-size: 11px;
      text-transform: uppercase;
      letter-spacing: 0.05em;
      color: var(--text-muted);
      font-weight: 500;
    }

    .kpi-value {
      font-size: 24px;
      font-weight: 600;
      letter-spacing: -0.02em;
      font-family: var(--font-mono);
      color: var(--text);
    }

    .kpi-value.green { color: var(--green); }
    .kpi-value.amber { color: var(--amber); }
    .kpi-value.red { color: var(--red); }

    .kpi-sub {
      font-size: 11px;
      color: var(--text-secondary);
    }

    .progress-track {
      width: 100%;
      height: 4px;
      background: #222222;
      border-radius: 2px;
      overflow: hidden;
      margin-top: 4px;
    }

    .progress-bar {
      height: 100%;
      width: 0%;
      background: var(--green);
      transition: width 0.2s ease;
    }

    .progress-bar.green { background: var(--green); }
    .progress-bar.amber { background: var(--amber); }
    .progress-bar.red { background: var(--red); }

    .brand-row {
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .align-right {
      text-align: right;
    }

    .mt-8 {
      margin-top: 8px;
    }

    .ignore-pills {
      display: flex;
      flex-wrap: wrap;
      gap: 4px;
      margin-top: 2px;
    }

    .ignore-pill {
      font-family: var(--font-mono);
      font-size: 10px;
      padding: 1px 6px;
      border-radius: 3px;
      border: 1px solid var(--border);
      color: var(--text-muted);
    }

    .ignore-pill.active {
      color: var(--green);
      border-color: rgba(16, 185, 129, 0.35);
      background: var(--green-dim);
    }

    /* Sections */
    .card {
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 8px;
      overflow: hidden;
    }

    .card-header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding: 14px 16px;
      border-bottom: 1px solid var(--border);
      gap: 12px;
      flex-wrap: wrap;
    }

    .card-title-group {
      display: flex;
      flex-direction: column;
      gap: 2px;
    }

    .card-title {
      font-size: 14px;
      font-weight: 600;
      color: var(--text);
    }

    .card-subtitle {
      font-size: 12px;
      color: var(--text-muted);
    }

    .card-body {
      padding: 16px;
    }

    .card-body.flush {
      padding: 0;
    }

    /* Tables & Lists */
    table {
      width: 100%;
      border-collapse: collapse;
    }

    th {
      text-align: left;
      font-size: 11px;
      font-weight: 500;
      text-transform: uppercase;
      letter-spacing: 0.04em;
      color: var(--text-muted);
      padding: 10px 16px;
      border-bottom: 1px solid var(--border);
      background: #111111;
    }

    td {
      padding: 10px 16px;
      border-bottom: 1px solid #1E1E1E;
      font-size: 12px;
      vertical-align: middle;
    }

    tr:last-child td {
      border-bottom: none;
    }

    tr:hover td {
      background: var(--surface-hover);
    }

    .num {
      text-align: right;
      font-family: var(--font-mono);
      white-space: nowrap;
    }

    .file-link {
      background: none;
      border: none;
      color: var(--text);
      font-family: var(--font-mono);
      font-size: 12px;
      cursor: pointer;
      text-align: left;
      padding: 0;
      word-break: break-all;
    }

    .file-link:hover {
      color: var(--green);
      text-decoration: underline;
    }

    .reason-tag {
      display: inline-block;
      margin-left: 8px;
      font-size: 10px;
      color: var(--text-muted);
      border: 1px solid var(--border);
      padding: 1px 5px;
      border-radius: 3px;
      font-family: var(--font-sans);
    }

    .empty-state {
      padding: 20px 16px;
      font-size: 12px;
      color: var(--text-secondary);
      display: flex;
      align-items: center;
      gap: 8px;
    }

    .status-dot {
      width: 8px;
      height: 8px;
      border-radius: 50%;
      flex-shrink: 0;
    }

    .status-dot.green { background: var(--green); }
    .status-dot.amber { background: var(--amber); }
    .status-dot.red { background: var(--red); }

    /* License Section */
    .license-row {
      display: flex;
      align-items: center;
      gap: 10px;
      flex-wrap: wrap;
    }

    .input {
      flex: 1;
      min-width: 240px;
      background: var(--bg);
      border: 1px solid var(--border);
      border-radius: 6px;
      padding: 8px 12px;
      color: var(--text);
      font-family: var(--font-mono);
      font-size: 12px;
      outline: none;
    }

    .input:focus {
      border-color: var(--green);
    }

    .pro-meta {
      display: flex;
      align-items: center;
      justify-content: space-between;
      flex-wrap: wrap;
      gap: 12px;
    }

    .pro-details {
      display: flex;
      flex-direction: column;
      gap: 4px;
    }

    .mono {
      font-family: var(--font-mono);
    }

    .license-feedback {
      margin-top: 10px;
      padding: 8px 12px;
      border-radius: 6px;
      font-size: 12px;
      border: 1px solid var(--border);
    }

    .license-feedback.success {
      border-color: rgba(16, 185, 129, 0.4);
      background: var(--green-dim);
      color: #A7F3D0;
    }

    .license-feedback.error {
      border-color: rgba(239, 68, 68, 0.4);
      background: var(--red-dim);
      color: #FECACA;
    }

    /* Footer */
    .footer {
      display: flex;
      align-items: center;
      justify-content: space-between;
      padding-top: 8px;
      border-top: 1px solid var(--border);
      color: var(--text-muted);
      font-size: 11px;
      flex-wrap: wrap;
      gap: 8px;
    }
  </style>
</head>
<body>
  <div class="container">
    <header class="header">
      <div class="brand">
        <div class="brand-mark" aria-hidden="true">
          <svg width="16" height="16" viewBox="0 0 24 24" fill="none">
            <path d="M12 2L4 5.5V11.5C4 16.8 7.4 21.4 12 22.8C16.6 21.4 20 16.8 20 11.5V5.5L12 2Z" stroke="#10B981" stroke-width="2" stroke-linejoin="round"/>
            <path d="M9 12.2L11.2 14.4L15.5 9.8" stroke="#F5F5F5" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"/>
          </svg>
        </div>
        <div>
          <div class="brand-row">
            <span class="brand-title">TokGuard</span>
            <span id="tierBadge" class="badge badge-free">FREE</span>
          </div>
          <div id="workspaceLabel" class="workspace-label">Waiting for workspace scan...</div>
        </div>
      </div>
      <button id="btnRescan" class="btn" type="button">Rescan</button>
    </header>

    <div id="noticeBanner" class="notice" role="status"></div>

    <section class="kpi-grid" aria-label="Workspace metrics">
      <div class="kpi-card">
        <div class="kpi-label">Total Tokens</div>
        <div id="kpiTokens" class="kpi-value">--</div>
        <div id="kpiTokensSub" class="kpi-sub">Active AI context weight</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Context Impact</div>
        <div id="kpiImpact" class="kpi-value">--</div>
        <div class="progress-track">
          <div id="kpiImpactBar" class="progress-bar"></div>
        </div>
        <div id="kpiImpactSub" class="kpi-sub">of 200k reference window</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Exposed Secrets</div>
        <div id="kpiSecrets" class="kpi-value">--</div>
        <div id="kpiSecretsSub" class="kpi-sub">Sensitive files &amp; inline keys</div>
      </div>
      <div class="kpi-card">
        <div class="kpi-label">Protected Ignore Files</div>
        <div id="kpiIgnore" class="kpi-value">--</div>
        <div id="kpiIgnorePills" class="ignore-pills"></div>
      </div>
    </section>

    <section class="card" aria-label="Secret Firewall">
      <div class="card-header">
        <div class="card-title-group">
          <h2 class="card-title">Secret Firewall</h2>
          <span class="card-subtitle">Sensitive files and leaked credentials detected locally (secret values are never stored)</span>
        </div>
        <button id="btnShieldSecrets" class="btn btn-primary" type="button">Shield All Secrets</button>
      </div>
      <div id="secretsBody" class="card-body flush">
        <div class="empty-state">Scanning workspace...</div>
      </div>
    </section>

    <section class="card" aria-label="Token Diet">
      <div class="card-header">
        <div class="card-title-group">
          <h2 class="card-title">Token Diet (Top Quota Killers)</h2>
          <span class="card-subtitle">Top 15 largest files by token weight across your workspace</span>
        </div>
        <button id="btnTokenDiet" class="btn" type="button">1-Click Token Diet [PRO]</button>
      </div>
      <div id="dietBody" class="card-body flush">
        <div class="empty-state">Scanning workspace...</div>
      </div>
    </section>

    <section class="card" aria-label="License and Upgrade">
      <div class="card-header">
        <div class="card-title-group">
          <h2 class="card-title">License &amp; Upgrade</h2>
          <span class="card-subtitle">Polar.sh license validation — Free includes 1 protected project; PRO unlocks unlimited projects &amp; 1-Click Token Diet</span>
        </div>
      </div>
      <div id="licenseBody" class="card-body"></div>
    </section>

    <footer class="footer">
      <span id="footerVersion">TokGuard v1.0.0 — Local-only scanner</span>
      <button id="btnCopyTelemetry" class="btn btn-ghost" type="button">Copy AI Diagnostic Telemetry Bundle</button>
    </footer>
  </div>

  <script nonce="${nonce}">
    (function () {
      const vscode = acquireVsCodeApi();
      const AGENT_FILES = ${ignoreFilesJson};

      const elTierBadge = document.getElementById("tierBadge");
      const elWorkspaceLabel = document.getElementById("workspaceLabel");
      const elNotice = document.getElementById("noticeBanner");
      const elBtnRescan = document.getElementById("btnRescan");
      const elBtnShieldSecrets = document.getElementById("btnShieldSecrets");
      const elBtnTokenDiet = document.getElementById("btnTokenDiet");
      const elBtnCopyTelemetry = document.getElementById("btnCopyTelemetry");

      const elKpiTokens = document.getElementById("kpiTokens");
      const elKpiTokensSub = document.getElementById("kpiTokensSub");
      const elKpiImpact = document.getElementById("kpiImpact");
      const elKpiImpactBar = document.getElementById("kpiImpactBar");
      const elKpiImpactSub = document.getElementById("kpiImpactSub");
      const elKpiSecrets = document.getElementById("kpiSecrets");
      const elKpiSecretsSub = document.getElementById("kpiSecretsSub");
      const elKpiIgnore = document.getElementById("kpiIgnore");
      const elKpiIgnorePills = document.getElementById("kpiIgnorePills");

      const elSecretsBody = document.getElementById("secretsBody");
      const elDietBody = document.getElementById("dietBody");
      const elLicenseBody = document.getElementById("licenseBody");
      const elFooterVersion = document.getElementById("footerVersion");

      function escapeHtml(value) {
        return String(value)
          .replace(/&/g, "&amp;")
          .replace(/</g, "&lt;")
          .replace(/>/g, "&gt;")
          .replace(/"/g, "&quot;")
          .replace(/'/g, "&#39;");
      }

      function formatTokens(n) {
        if (n >= 1000000) return (n / 1000000).toFixed(2) + "M";
        if (n >= 1000) return (n / 1000).toFixed(1) + "k";
        return String(n);
      }

      function showNotice(notice) {
        if (!notice || !notice.text) {
          elNotice.className = "notice";
          elNotice.textContent = "";
          return;
        }
        elNotice.className = "notice visible " + notice.kind;
        elNotice.textContent = "";

        const textSpan = document.createElement("span");
        textSpan.className = "notice-text";
        textSpan.textContent = notice.text;
        elNotice.appendChild(textSpan);

        if (notice.showUpgradeCta) {
          const ctaBtn = document.createElement("button");
          ctaBtn.type = "button";
          ctaBtn.className = "btn btn-primary";
          ctaBtn.textContent = "Unlock Lifetime PRO ($29)";
          ctaBtn.addEventListener("click", function () {
            vscode.postMessage({ type: "openCheckout" });
          });
          elNotice.appendChild(ctaBtn);
          elNotice.scrollIntoView({ behavior: "smooth", block: "center" });
        }
      }

      function renderSecrets(report) {
        if (!report) {
          elSecretsBody.innerHTML = '<div class="empty-state">No workspace folder open.</div>';
          return;
        }

        const rows = [];

        for (const sf of report.sensitiveFiles) {
          rows.push({
            path: sf.relativePath,
            line: null,
            detail: sf.sensitiveReason || "Sensitive file",
            status: sf.shieldStatus,
          });
        }

        for (const finding of report.secretFindings) {
          rows.push({
            path: finding.filePath,
            line: finding.line,
            detail: finding.secretType + " (line " + finding.line + ")",
            status: finding.shieldStatus,
          });
        }

        if (rows.length === 0) {
          elSecretsBody.innerHTML =
            '<div class="empty-state"><span class="status-dot green"></span>No exposed secrets or sensitive files detected in workspace.</div>';
          return;
        }

        let html =
          '<table><thead><tr><th>Path</th><th>Detection</th><th class="align-right">Status</th></tr></thead><tbody>';
        for (const row of rows) {
          const badgeClass = row.status === "SHIELDED" ? "badge-shielded" : "badge-exposed";
          const lineAttr = row.line ? ' data-line="' + Number(row.line) + '"' : "";
          html +=
            "<tr>" +
            '<td><button type="button" class="file-link" data-open-path="' +
            escapeHtml(row.path) +
            '"' +
            lineAttr +
            ">" +
            escapeHtml(row.path) +
            "</button></td>" +
            "<td>" +
            escapeHtml(row.detail) +
            "</td>" +
            '<td class="align-right"><span class="badge ' +
            badgeClass +
            '">' +
            escapeHtml(row.status) +
            "</span></td>" +
            "</tr>";
        }
        html += "</tbody></table>";
        elSecretsBody.innerHTML = html;
      }

      function renderDiet(report, isPro) {
        elBtnTokenDiet.textContent = isPro
          ? "1-Click Token Diet"
          : "1-Click Token Diet [PRO]";
        elBtnTokenDiet.className = isPro ? "btn btn-primary" : "btn";

        if (!report) {
          elDietBody.innerHTML = '<div class="empty-state">No workspace folder open.</div>';
          return;
        }

        if (!report.topHeavyFiles || report.topHeavyFiles.length === 0) {
          elDietBody.innerHTML =
            '<div class="empty-state"><span class="status-dot green"></span>No scannable files found in workspace.</div>';
          return;
        }

        let html =
          '<table><thead><tr><th>Path</th><th class="num">Tokens</th><th class="num">% of Total</th><th class="align-right">Status</th></tr></thead><tbody>';
        for (const file of report.topHeavyFiles) {
          const badgeClass =
            file.shieldStatus === "SHIELDED"
              ? "badge-shielded"
              : file.isQuotaKiller
                ? "badge-warn"
                : "badge-free";
          const reasonTag = file.quotaKillerReason
            ? '<span class="reason-tag">' + escapeHtml(file.quotaKillerReason) + "</span>"
            : "";
          const tokenDisplay = file.isHeavyBinary
            ? "Binary >5MB"
            : file.tokens.toLocaleString("en-US");

          html +=
            "<tr>" +
            '<td><button type="button" class="file-link" data-open-path="' +
            escapeHtml(file.relativePath) +
            '">' +
            escapeHtml(file.relativePath) +
            "</button>" +
            reasonTag +
            "</td>" +
            '<td class="num">' +
            escapeHtml(tokenDisplay) +
            "</td>" +
            '<td class="num">' +
            escapeHtml(file.percentageOfWorkspace.toFixed(1)) +
            "%</td>" +
            '<td class="align-right"><span class="badge ' +
            badgeClass +
            '">' +
            escapeHtml(file.shieldStatus) +
            "</span></td>" +
            "</tr>";
        }
        html += "</tbody></table>";
        elDietBody.innerHTML = html;
      }

      function renderLicense(license, notice) {
        const feedbackHtml =
          notice && notice.scope === "license" && notice.text
            ? '<div class="license-feedback ' +
              escapeHtml(notice.kind) +
              '">' +
              escapeHtml(notice.text) +
              "</div>"
            : "";

        if (license.tier === "pro") {
          const validatedDate = license.validatedAt
            ? new Date(license.validatedAt).toLocaleString()
            : "Verified";
          elLicenseBody.innerHTML =
            '<div class="pro-meta">' +
            '<div class="pro-details">' +
            '<div class="brand-row">' +
            '<span class="status-dot green"></span>' +
            '<strong>PRO LIFETIME Active</strong>' +
            "</div>" +
            '<div class="kpi-sub">Key prefix: <span class="mono">' +
            escapeHtml(license.keyPrefix || "PRO") +
            "</span> &middot; Validated: " +
            escapeHtml(validatedDate) +
            "</div>" +
            '<div class="kpi-sub">Unlimited protected projects, 1-Click Token Diet, and full real-time firewall enabled.</div>' +
            "</div>" +
            '<span class="badge badge-pro">PRO LIFETIME</span>' +
            "</div>" +
            feedbackHtml;
          return;
        }

        elLicenseBody.innerHTML =
          '<div class="license-row">' +
          '<input id="licenseInput" class="input" type="text" placeholder="Enter Polar.sh license key..." autocomplete="off" spellcheck="false" />' +
          '<button id="btnActivateLicense" class="btn btn-primary" type="button">Activate License</button>' +
          '<button id="btnGetPro" class="btn" type="button">Get Lifetime PRO ($29)</button>' +
          "</div>" +
          '<div class="kpi-sub mt-8">Protected projects used on Free tier: <span class="mono">' +
          Number(license.protectedProjectHashes.length) +
          " / 1</span></div>" +
          feedbackHtml;

        const inputEl = document.getElementById("licenseInput");
        const activateBtn = document.getElementById("btnActivateLicense");
        const checkoutBtn = document.getElementById("btnGetPro");

        if (activateBtn && inputEl) {
          activateBtn.addEventListener("click", function () {
            const val = inputEl.value.trim();
            activateBtn.disabled = true;
            activateBtn.textContent = "Validating...";
            vscode.postMessage({ type: "activateLicense", key: val });
          });
          inputEl.addEventListener("keydown", function (ev) {
            if (ev.key === "Enter") {
              activateBtn.click();
            }
          });
        }
        if (checkoutBtn) {
          checkoutBtn.addEventListener("click", function () {
            vscode.postMessage({ type: "openCheckout" });
          });
        }
      }

      function renderState(payload) {
        const { report, license, version, contextReference, scanning, notice } = payload;
        const isPro = license.tier === "pro";

        elFooterVersion.textContent = "TokGuard v" + version + " — 100% Local Workspace Scanner";

        elTierBadge.textContent = isPro ? "PRO LIFETIME" : "FREE";
        elTierBadge.className = "badge " + (isPro ? "badge-pro" : "badge-free");

        elBtnRescan.disabled = Boolean(scanning);
        elBtnRescan.textContent = scanning ? "Scanning..." : "Rescan";

        if (notice) {
          showNotice(notice);
        }

        if (!report) {
          elWorkspaceLabel.textContent = "No active workspace folder";
          elKpiTokens.textContent = "--";
          elKpiImpact.textContent = "--";
          elKpiSecrets.textContent = "--";
          elKpiIgnore.textContent = "0 / 3";
          elKpiIgnorePills.innerHTML = "";
        } else {
          elWorkspaceLabel.textContent =
            report.workspaceName +
            " · " +
            report.totalFilesScanned +
            " files scanned in " +
            report.durationMs +
            " ms";

          elKpiTokens.textContent = formatTokens(report.activeTokens);
          elKpiTokens.className =
            "kpi-value " + (report.activeTokens > 150000 ? "amber" : "");
          elKpiTokensSub.textContent =
            report.shieldedTokens > 0
              ? formatTokens(report.shieldedTokens) + " tokens shielded from AI context"
              : report.rawTotalTokens.toLocaleString("en-US") + " total workspace tokens";

          const pct = report.contextImpactPercent;
          const pctTone = pct >= 75 ? "red" : pct >= 50 ? "amber" : "green";
          elKpiImpact.textContent = pct.toFixed(1) + "%";
          elKpiImpact.className = "kpi-value " + pctTone;
          elKpiImpactBar.style.width = Math.min(100, pct) + "%";
          elKpiImpactBar.className = "progress-bar " + pctTone;
          elKpiImpactSub.textContent =
            "of " + (contextReference / 1000).toFixed(0) + "k reference window";

          elKpiSecrets.textContent = String(report.exposedSecretsCount);
          elKpiSecrets.className =
            "kpi-value " + (report.exposedSecretsCount > 0 ? "red" : "green");
          elKpiSecretsSub.textContent =
            report.exposedSecretsCount > 0
              ? "Immediate shielding recommended"
              : "All detected secrets shielded";

          elKpiIgnore.textContent = report.activeIgnoreFilesCount + " / 3";
          elKpiIgnore.className =
            "kpi-value " +
            (report.activeIgnoreFilesCount === 3
              ? "green"
              : report.activeIgnoreFilesCount > 0
                ? "amber"
                : "");

          let pillsHtml = "";
          for (const fname of AGENT_FILES) {
            const st = report.ignoreFilesStatus[fname];
            const isActive = st && st.exists && st.ruleCount > 0;
            pillsHtml +=
              '<span class="ignore-pill ' +
              (isActive ? "active" : "") +
              '">' +
              escapeHtml(fname) +
              "</span>";
          }
          elKpiIgnorePills.innerHTML = pillsHtml;
        }

        renderSecrets(report);
        renderDiet(report, isPro);
        renderLicense(license, notice);
      }

      // Event listeners
      elBtnRescan.addEventListener("click", function () {
        vscode.postMessage({ type: "rescan" });
      });

      elBtnShieldSecrets.addEventListener("click", function () {
        vscode.postMessage({ type: "shieldSecrets" });
      });

      elBtnTokenDiet.addEventListener("click", function () {
        vscode.postMessage({ type: "applyTokenDiet" });
      });

      elBtnCopyTelemetry.addEventListener("click", function () {
        vscode.postMessage({ type: "copyTelemetry" });
      });

      document.body.addEventListener("click", function (ev) {
        const target = ev.target;
        if (target && target.dataset && target.dataset.openPath) {
          const line = target.dataset.line ? Number(target.dataset.line) : undefined;
          vscode.postMessage({
            type: "openFile",
            relativePath: target.dataset.openPath,
            line: line,
          });
        }
      });

      window.addEventListener("message", function (event) {
        const msg = event.data;
        if (msg && msg.type === "stateUpdate" && msg.payload) {
          renderState(msg.payload);
        }
      });

      vscode.postMessage({ type: "ready" });
    })();
  </script>
</body>
</html>`;
  }

  private dispose(): void {
    TokGuardDashboardPanel.currentPanel = null;
    while (this.disposables.length > 0) {
      const disposable = this.disposables.pop();
      if (disposable) {
        disposable.dispose();
      }
    }
  }
}
