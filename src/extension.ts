import * as vscode from "vscode";
import { POLAR_CHECKOUT_URL } from "./config";
import { LicenseManager } from "./licenseManager";
import { ScanReport, scanWorkspace } from "./scanner";
import { ShieldEngine } from "./shieldEngine";
import { StatusBarController } from "./statusBar";
import { TelemetryService } from "./telemetry";
import { TokGuardDashboardPanel } from "./webviewPanel";

export function activate(context: vscode.ExtensionContext): void {
  const telemetry = TelemetryService.getInstance();
  const licenseManager = new LicenseManager(context, telemetry);
  const statusBar = new StatusBarController();
  const shieldEngine = new ShieldEngine(licenseManager, telemetry);

  let latestReport: ScanReport | null = null;
  let activeScanPromise: Promise<ScanReport | null> | null = null;

  const getPrimaryWorkspaceRoot = (): string | null => {
    const folders = vscode.workspace.workspaceFolders;
    if (!folders || folders.length === 0) {
      return null;
    }
    return folders[0].uri.fsPath;
  };

  const runWorkspaceScan = async (): Promise<ScanReport | null> => {
    if (activeScanPromise) {
      return activeScanPromise;
    }

    activeScanPromise = (async () => {
      const workspaceRoot = getPrimaryWorkspaceRoot();
      if (!workspaceRoot) {
        latestReport = null;
        statusBar.setNoWorkspace();
        TokGuardDashboardPanel.updateIfOpen(null, false);
        return null;
      }

      statusBar.setScanning();
      TokGuardDashboardPanel.updateIfOpen(latestReport, true);

      try {
        const report = await scanWorkspace(workspaceRoot, telemetry);
        latestReport = report;
        statusBar.updateFromReport(report);
        TokGuardDashboardPanel.updateIfOpen(report, false);
        return report;
      } catch (error) {
        telemetry.recordError("Extension.runWorkspaceScan", error);
        statusBar.setIdle();
        TokGuardDashboardPanel.updateIfOpen(latestReport, false);
        return latestReport;
      } finally {
        activeScanPromise = null;
      }
    })();

    return activeScanPromise;
  };

  const openDashboard = (): void => {
    const panel = TokGuardDashboardPanel.createOrShow(
      licenseManager,
      shieldEngine,
      telemetry,
      {
        onRescan: runWorkspaceScan,
        onCopyTelemetry: async () => {
          await telemetry.copyDiagnosticBundle(
            context,
            licenseManager.getState()
          );
        },
      },
      latestReport
    );

    if (!latestReport) {
      void runWorkspaceScan().then((report) => {
        panel.updateState(report, false);
      });
    }
  };

  const openDashboardCmd = vscode.commands.registerCommand(
    "tokguard.openDashboard",
    () => {
      openDashboard();
    }
  );

  const scanNowCmd = vscode.commands.registerCommand(
    "tokguard.scanNow",
    async () => {
      const report = await runWorkspaceScan();
      if (!report) {
        void vscode.window.showInformationMessage(
          "TokGuard: Open a workspace folder to scan token weight and secrets."
        );
        return;
      }
      const secretsMsg =
        report.exposedSecretsCount > 0
          ? `${report.exposedSecretsCount} exposed secret${report.exposedSecretsCount === 1 ? "" : "s"}`
          : "no exposed secrets";
      void vscode.window.showInformationMessage(
        `TokGuard Scan Complete: ${report.activeTokens.toLocaleString("en-US")} active tokens (${report.contextImpactPercent}% of 200k), ${secretsMsg}.`
      );
    }
  );

  const activateLicenseCmd = vscode.commands.registerCommand(
    "tokguard.activateLicense",
    async () => {
      const key = await vscode.window.showInputBox({
        title: "TokGuard PRO Lifetime License Activation",
        prompt: "Enter your Polar.sh license key",
        placeHolder: "XXXX-XXXX-XXXX-XXXX",
        ignoreFocusOut: true,
        password: true,
      });

      if (key === undefined) {
        return;
      }

      const result = await licenseManager.validateAndActivate(key);
      if (result.success) {
        void vscode.window.showInformationMessage(`TokGuard: ${result.message}`);
      } else {
        void vscode.window.showErrorMessage(`TokGuard: ${result.message}`);
      }
      TokGuardDashboardPanel.updateIfOpen(latestReport, false);
    }
  );

  const copyTelemetryCmd = vscode.commands.registerCommand(
    "tokguard.copyTelemetry",
    async () => {
      try {
        await telemetry.copyDiagnosticBundle(context, licenseManager.getState());
      } catch (error) {
        telemetry.recordError("Extension.copyTelemetry", error);
        void vscode.window.showErrorMessage(
          "TokGuard: Failed to copy diagnostic telemetry bundle."
        );
      }
    }
  );

  const licenseListener = licenseManager.onDidChange(() => {
    TokGuardDashboardPanel.updateIfOpen(latestReport, false);
  });

  const workspaceFoldersListener = vscode.workspace.onDidChangeWorkspaceFolders(
    () => {
      void runWorkspaceScan();
    }
  );

  const firewallDisposable = shieldEngine.startRealtimeFirewall({
    getWorkspaceRoot: getPrimaryWorkspaceRoot,
    onRescanRequested: async () => {
      await runWorkspaceScan();
    },
    onOpenDashboard: openDashboard,
    onShieldSinglePath: async (workspaceRoot, relativePath) => {
      const res = await shieldEngine.shieldSpecificPaths(workspaceRoot, [
        relativePath,
      ]);
      if (res.success) {
        await runWorkspaceScan();
        void vscode.window.showInformationMessage(`TokGuard: ${res.message}`);
      } else if (res.upgradeRequired) {
        TokGuardDashboardPanel.updateIfOpen(latestReport, false, {
          kind: "warning",
          text: res.message,
          showUpgradeCta: true,
        });
        void vscode.window
          .showInformationMessage(res.message, "Unlock PRO ($29)")
          .then((selection) => {
            if (selection === "Unlock PRO ($29)") {
              void vscode.env.openExternal(vscode.Uri.parse(POLAR_CHECKOUT_URL));
            }
          });
      } else {
        void vscode.window.showWarningMessage(`TokGuard: ${res.message}`);
      }
    },
  });

  context.subscriptions.push(
    licenseManager,
    statusBar,
    openDashboardCmd,
    scanNowCmd,
    activateLicenseCmd,
    copyTelemetryCmd,
    licenseListener,
    workspaceFoldersListener,
    firewallDisposable,
    {
      dispose: () => {
        TokGuardDashboardPanel.disposeCurrent();
      },
    }
  );

  // Trigger initial non-blocking workspace scan on startup
  setImmediate(() => {
    void runWorkspaceScan();
  });
}

export function deactivate(): void {
  TokGuardDashboardPanel.disposeCurrent();
}
