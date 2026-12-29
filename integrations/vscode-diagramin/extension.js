// Copyright 2026 CROW Innovations
// SPDX-License-Identifier: Apache-2.0
"use strict";

const crypto = require("crypto");
const path = require("path");
const vscode = require("vscode");

function isLoopbackUrl(rawUrl) {
  try {
    const parsed = new URL(rawUrl);
    return (
      (parsed.protocol === "http:" || parsed.protocol === "https:") &&
      (parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost")
    );
  } catch (_err) {
    return false;
  }
}

function activate(context) {
  const disposable = vscode.commands.registerCommand("diagramin.openArchitecture", async () => {
    const cfg = vscode.workspace.getConfiguration("diagramin");
    const baseUrl = String(cfg.get("loopbackUrl") || "http://127.0.0.1:8088").replace(/\/+$/, "");

    if (!isLoopbackUrl(baseUrl)) {
      vscode.window.showErrorMessage(
        "DIAGRAMIN refuses non-loopback endpoints in the IDE extension to prevent external leakage."
      );
      return;
    }

    const wsFolders = vscode.workspace.workspaceFolders || [];
    const folderName = wsFolders.length ? path.basename(wsFolders[0].uri.fsPath) : "";
    const targetUrl = folderName ? `${baseUrl}/local/${encodeURIComponent(folderName)}` : `${baseUrl}/`;
    const nonce = crypto.randomBytes(18).toString("base64");

    const panel = vscode.window.createWebviewPanel(
      "diagraminStudio",
      folderName ? `DIAGRAMIN · ${folderName}` : "DIAGRAMIN 3D Studio",
      vscode.ViewColumn.Beside,
      { enableScripts: true, retainContextWhenHidden: true }
    );

    panel.webview.html = `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8" />
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; frame-src ${baseUrl}; style-src 'unsafe-inline'; script-src 'nonce-${nonce}';" />
<style>
  html, body, iframe { margin: 0; padding: 0; width: 100%; height: 100%; border: 0; overflow: hidden; background: #EDE4FC; }
</style>
</head>
<body>
  <iframe id="studioFrame" src="${targetUrl}" sandbox="allow-scripts allow-same-origin allow-downloads"></iframe>
  <script nonce="${nonce}">
    const vscodeApi = acquireVsCodeApi();
    window.addEventListener("message", (ev) => {
      if (ev.data && ev.data.type === "diagramin-open-file" && typeof ev.data.path === "string") {
        vscodeApi.postMessage({ type: "openFile", relPath: ev.data.path, line: Number(ev.data.line || 1) });
      }
    });
  </script>
</body>
</html>`;

    panel.webview.onDidReceiveMessage(async (msg) => {
      if (!msg || msg.type !== "openFile" || !wsFolders.length) return;
      const rootPath = wsFolders[0].uri.fsPath;
      const candidate = path.resolve(rootPath, String(msg.relPath || ""));
      if (!candidate.startsWith(rootPath + path.sep)) return;
      try {
        const doc = await vscode.workspace.openTextDocument(candidate);
        const lineIdx = Math.max(0, (Number(msg.line) || 1) - 1);
        await vscode.window.showTextDocument(doc, {
          viewColumn: vscode.ViewColumn.One,
          selection: new vscode.Range(lineIdx, 0, lineIdx, 0),
        });
      } catch (_err) {
        // Ignore directory clicks or unreadable paths
      }
    });
  });

  context.subscriptions.push(disposable);
}

function deactivate() {}

module.exports = { activate, deactivate };
