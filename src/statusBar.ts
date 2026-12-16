import * as vscode from "vscode";
import { HIGH_TOKEN_WARNING_THRESHOLD } from "./config";
import { ScanReport } from "./scanner";

export function formatTokenCount(tokens: number): string {
  if (tokens >= 1_000_000) {
    return `${(tokens / 1_000_000).toFixed(2)}M`;
  }
  if (tokens >= 1_000) {
    return `${(tokens / 1_000).toFixed(1)}k`;
  }
  return String(tokens);
}

export class StatusBarController implements vscode.Disposable {
  private readonly item: vscode.StatusBarItem;

  constructor() {
    this.item = vscode.window.createStatusBarItem(
      vscode.StatusBarAlignment.Right,
      1000
    );
    this.item.command = "tokguard.openDashboard";
    this.item.name = "TokGuard Monitor";
    this.setIdle();
    this.item.show();
  }

  public setScanning(): void {
    this.item.text = "$(sync~spin) TokGuard: Scanning...";
    this.item.backgroundColor = undefined;
    this.item.tooltip = "TokGuard is scanning workspace token weight and secrets...";
  }

  public setIdle(): void {
    this.item.text = "$(shield) TokGuard | Ready";
    this.item.backgroundColor = undefined;
    this.item.tooltip = "Click to open TokGuard Dashboard";
  }

  public setNoWorkspace(): void {
    this.item.text = "$(shield) TokGuard | No workspace";
    this.item.backgroundColor = undefined;
    this.item.tooltip = "Open a folder or workspace to monitor AI token weight and secrets.";
  }

  public updateFromReport(report: ScanReport): void {
    const tokFormatted = formatTokenCount(report.activeTokens);

    if (report.exposedSecretsCount > 0) {
      const noun = report.exposedSecretsCount === 1 ? "secret" : "secrets";
      this.item.text = `$(warning) ${tokFormatted} tok | ${report.exposedSecretsCount} ${noun} exposed`;
      this.item.backgroundColor = new vscode.ThemeColor(
        "statusBarItem.errorBackground"
      );
    } else if (report.activeTokens > HIGH_TOKEN_WARNING_THRESHOLD) {
      this.item.text = `$(flame) ${tokFormatted} tok | Diet needed`;
      this.item.backgroundColor = new vscode.ThemeColor(
        "statusBarItem.warningBackground"
      );
    } else {
      this.item.text = `$(shield) ${tokFormatted} tok | Shielded`;
      this.item.backgroundColor = undefined;
    }

    const tooltipLines = [
      `TokGuard — ${report.workspaceName}`,
      `Active AI Context: ${report.activeTokens.toLocaleString("en-US")} tokens (${report.contextImpactPercent}% of 200k)`,
      `Shielded Savings: ${report.shieldedTokens.toLocaleString("en-US")} tokens`,
      `Exposed Secrets: ${report.exposedSecretsCount}`,
      `Quota Killers: ${report.quotaKillers.length}`,
      `Agent Ignore Files: ${report.activeIgnoreFilesCount} / 3 active`,
      "",
      "Click to open TokGuard Dashboard",
    ];
    this.item.tooltip = tooltipLines.join("\n");
  }

  public dispose(): void {
    this.item.dispose();
  }
}
