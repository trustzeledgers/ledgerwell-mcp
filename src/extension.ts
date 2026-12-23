import * as vscode from "vscode";
import * as cp from "child_process";
import * as crypto from "crypto";
import * as fs from "fs";
import * as path from "path";

type VerifyState = "ready" | "valid" | "invalid" | "running" | "idle";

let statusBar: vscode.StatusBarItem;
let diagnostics: vscode.DiagnosticCollection;
let output: vscode.OutputChannel;

export function activate(context: vscode.ExtensionContext): void {
  output = vscode.window.createOutputChannel("LedgerWell Verifier");
  diagnostics = vscode.languages.createDiagnosticCollection("ledgerwell");
  statusBar = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Left, 100);
  statusBar.command = "ledgerwell.verifyBundle";
  context.subscriptions.push(output, diagnostics, statusBar);

  context.subscriptions.push(
    vscode.commands.registerCommand("ledgerwell.verifyBundle", () => verifyBundle(context)),
    vscode.commands.registerCommand("ledgerwell.sealFile", () => sealActiveFile()),
    vscode.commands.registerCommand("ledgerwell.inspectKernelSpec", () => inspectKernelSpec(context)),
    vscode.workspace.onDidChangeWorkspaceFolders(() => {
      void refreshStatus();
    })
  );

  void refreshStatus();
}

export function deactivate(): void {
  // disposables handled by context subscriptions
}

function setStatus(state: VerifyState, detail?: string): void {
  switch (state) {
    case "valid":
      statusBar.text = "$(verified) LedgerWell: BUNDLE: VALID";
      statusBar.tooltip = detail ?? "All seals and receipts verified offline.";
      statusBar.backgroundColor = undefined;
      statusBar.show();
      return;
    case "invalid":
      statusBar.text = "$(error) LedgerWell: BUNDLE: INVALID";
      statusBar.tooltip = detail ?? "Verification failed. See Problems / LedgerWell output.";
      statusBar.backgroundColor = new vscode.ThemeColor("statusBarItem.errorBackground");
      statusBar.show();
      return;
    case "running":
      statusBar.text = "$(sync~spin) LedgerWell: Verifying...";
      statusBar.tooltip = "Running offline proof-bundle verification.";
      statusBar.backgroundColor = undefined;
      statusBar.show();
      return;
    case "ready":
      statusBar.text = "$(shield) LedgerWell: Ready";
      statusBar.tooltip = detail ?? "LedgerWell proof bundle detected. Click to verify.";
      statusBar.backgroundColor = undefined;
      statusBar.show();
      return;
    case "idle":
      statusBar.text = "$(shield) LedgerWell";
      statusBar.tooltip = "Open a workspace containing seals/ and receipts/ to verify.";
      statusBar.backgroundColor = undefined;
      statusBar.hide();
      return;
  }
}

async function hasBundleLayout(folder: vscode.WorkspaceFolder): Promise<boolean> {
  const seals = path.join(folder.uri.fsPath, "seals");
  const receipts = path.join(folder.uri.fsPath, "receipts");
  return isDirectory(seals) && isDirectory(receipts);
}

async function refreshStatus(): Promise<void> {
  const folder = await pickBundleFolder(false);
  if (folder) {
    setStatus("ready", `Bundle detected: ${folder.uri.fsPath}`);
  } else {
    setStatus("idle");
  }
}

async function pickBundleFolder(promptUser: boolean): Promise<vscode.WorkspaceFolder | undefined> {
  const folders = vscode.workspace.workspaceFolders ?? [];
  const matches: vscode.WorkspaceFolder[] = [];
  for (const folder of folders) {
    if (await hasBundleLayout(folder)) {
      matches.push(folder);
    }
  }
  if (matches.length === 1) {
    return matches[0];
  }
  if (matches.length > 1) {
    if (!promptUser) {
      return matches[0];
    }
    const pick = await vscode.window.showQuickPick(
      matches.map((m) => ({ label: m.name, description: m.uri.fsPath, folder: m })),
      { placeHolder: "Select the LedgerWell proof bundle workspace folder" }
    );
    return pick?.folder;
  }
  if (promptUser && folders.length === 1) {
    return folders[0];
  }
  return undefined;
}

function isDirectory(p: string): boolean {
  try {
    return fs.statSync(p).isDirectory();
  } catch {
    return false;
  }
}

function isFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

async function verifyBundle(context: vscode.ExtensionContext): Promise<void> {
  const folder = await pickBundleFolder(true);
  if (!folder) {
    void vscode.window.showErrorMessage("LedgerWell: no workspace folder contains seals/ and receipts/.");
    return;
  }

  const verifier = resolveVerifier(folder, context);
  if (!verifier) {
    void vscode.window.showErrorMessage(
      "LedgerWell: verifier not found. Expected verifier/verify_bundle.py in the workspace or a bundled verifier."
    );
    return;
  }

  const python = await resolvePython();
  if (!python) {
    void vscode.window.showErrorMessage(
      "LedgerWell: Python 3.10+ not found. Install Python and ensure `python` or `python3` is on PATH."
    );
    return;
  }

  output.clear();
  output.show(true);
  output.appendLine(`LedgerWell Verifier v0.1.0`);
  output.appendLine(`Bundle:   ${folder.uri.fsPath}`);
  output.appendLine(`Verifier: ${verifier}`);
  output.appendLine(`Python:   ${python}`);
  output.appendLine("");
  setStatus("running");
  diagnostics.clear();

  const args = ["-B", verifier, "--bundle", folder.uri.fsPath];
  const result = await runProcess(python, args, folder.uri.fsPath);

  output.appendLine(result.stdout.trimEnd());
  if (result.stderr.trim()) {
    output.appendLine("");
    output.appendLine("[stderr]");
    output.appendLine(result.stderr.trimEnd());
  }
  output.appendLine("");
  output.appendLine(`Exit code: ${result.exitCode}`);

  const parsed = parseVerifierOutput(result.stdout);
  await publishDiagnostics(folder, parsed.failures);

  if (result.exitCode === 0) {
    setStatus("valid", `BUNDLE: VALID (${parsed.passCount} PASS)`);
    void vscode.window.showInformationMessage(`LedgerWell: BUNDLE: VALID (${parsed.passCount} PASS).`);
  } else {
    const detail = `BUNDLE: INVALID (${parsed.failCount} FAIL, ${parsed.passCount} PASS)`;
    setStatus("invalid", detail);
    void vscode.window.showErrorMessage(`LedgerWell: ${detail}. See Problems for failing files.`);
  }
}

function resolveVerifier(folder: vscode.WorkspaceFolder, context: vscode.ExtensionContext): string | undefined {
  const workspaceVerifier = path.join(folder.uri.fsPath, "verifier", "verify_bundle.py");
  if (isFile(workspaceVerifier)) {
    return workspaceVerifier;
  }
  const bundled = context.asAbsolutePath(path.join("bundled", "verify_bundle.py"));
  if (isFile(bundled)) {
    return bundled;
  }
  return undefined;
}

async function resolvePython(): Promise<string | undefined> {
  const candidates = process.platform === "win32" ? ["python", "python3", "py"] : ["python3", "python"];
  for (const cmd of candidates) {
    const ok = await canRun(cmd, ["--version"]);
    if (ok) {
      return cmd;
    }
  }
  return undefined;
}

function canRun(cmd: string, args: string[]): Promise<boolean> {
  return new Promise((resolve) => {
    const child = cp.spawn(cmd, args, { stdio: "ignore" });
    child.on("error", () => resolve(false));
    child.on("close", (code) => resolve(code === 0));
  });
}

type RunResult = { stdout: string; stderr: string; exitCode: number };

function runProcess(cmd: string, args: string[], cwd: string): Promise<RunResult> {
  return new Promise((resolve) => {
    const child = cp.spawn(cmd, args, { cwd, windowsHide: true });
    let stdout = "";
    let stderr = "";
    child.stdout.on("data", (d: Buffer) => {
      stdout += d.toString("utf8");
    });
    child.stderr.on("data", (d: Buffer) => {
      stderr += d.toString("utf8");
    });
    child.on("error", (err) => {
      resolve({ stdout, stderr: `${stderr}\n${String(err)}`.trim(), exitCode: 127 });
    });
    child.on("close", (code) => {
      resolve({ stdout, stderr, exitCode: code ?? 1 });
    });
  });
}

type ParsedFailure = { kind: "seal" | "receipt"; name: string; message: string };
type ParsedOutput = { passCount: number; failCount: number; failures: ParsedFailure[] };

function parseVerifierOutput(stdout: string): ParsedOutput {
  const failures: ParsedFailure[] = [];
  let passCount = 0;
  let failCount = 0;
  const lineRe = /^\[(seal|receipt)\]\s+(\S+)\s+(PASS|FAIL)\s+(.*)$/;
  for (const raw of stdout.split(/\r?\n/)) {
    const m = lineRe.exec(raw.trim());
    if (!m) {
      continue;
    }
    const kind = m[1] as "seal" | "receipt";
    const name = m[2];
    const status = m[3];
    const message = m[4].trim();
    if (status === "PASS") {
      passCount += 1;
    } else {
      failCount += 1;
      failures.push({ kind, name, message });
    }
  }
  return { passCount, failCount, failures };
}

async function publishDiagnostics(folder: vscode.WorkspaceFolder, failures: ParsedFailure[]): Promise<void> {
  const byFile = new Map<string, vscode.Diagnostic[]>();
  for (const failure of failures) {
    const dir = failure.kind === "seal" ? "seals" : "receipts";
    const filePath = path.join(folder.uri.fsPath, dir, failure.name);
    const uri = vscode.Uri.file(filePath);
    const range = await firstLineRange(uri);
    const diag = new vscode.Diagnostic(
      range,
      `LedgerWell ${failure.kind} verification failed: ${failure.message}`,
      vscode.DiagnosticSeverity.Error
    );
    diag.source = "LedgerWell";
    diag.code = failure.kind === "seal" ? "seal-verification" : "receipt-verification";
    const key = uri.toString();
    const list = byFile.get(key) ?? [];
    list.push(diag);
    byFile.set(key, list);
  }
  diagnostics.clear();
  for (const [key, list] of byFile.entries()) {
    diagnostics.set(vscode.Uri.parse(key), list);
  }
}

async function firstLineRange(uri: vscode.Uri): Promise<vscode.Range> {
  try {
    const doc = await vscode.workspace.openTextDocument(uri);
    return doc.lineAt(0).range;
  } catch {
    return new vscode.Range(new vscode.Position(0, 0), new vscode.Position(0, 1));
  }
}

function canonicalJson(value: unknown): string {
  return JSON.stringify(sortKeys(value));
}

function sortKeys(value: unknown): unknown {
  if (Array.isArray(value)) {
    return value.map(sortKeys);
  }
  if (value && typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const out: Record<string, unknown> = {};
    for (const key of Object.keys(obj).sort()) {
      out[key] = sortKeys(obj[key]);
    }
    return out;
  }
  return value;
}

async function sealActiveFile(): Promise<void> {
  const editor = vscode.window.activeTextEditor;
  if (!editor) {
    void vscode.window.showErrorMessage("LedgerWell: open a file to seal.");
    return;
  }
  const doc = editor.document;
  if (doc.isUntitled) {
    void vscode.window.showErrorMessage("LedgerWell: save the file before creating a seal.");
    return;
  }

  const filePath = doc.uri.fsPath;
  const fileName = path.basename(filePath);
  const defaultName = fileName.replace(/\.[^.]+$/, "") || "seal";

  const name = await vscode.window.showInputBox({
    title: "LedgerWell seal name",
    prompt: "Name recorded in the seal (used for the .seal.json filename).",
    value: defaultName,
    validateInput: (v) => (v.trim() ? undefined : "Name is required.")
  });
  if (!name) {
    return;
  }

  const dataRef = await vscode.window.showInputBox({
    title: "Data reference (optional)",
    prompt: "Optional data/input reference recorded in the seal (relative path or note).",
    value: fileName
  });

  const prediction = await vscode.window.showInputBox({
    title: "Prediction / expectation (optional)",
    prompt: "Optional short expectation recorded before execution.",
    value: ""
  });

  const body: Record<string, unknown> = {
    name: name.trim(),
    sealed_at: new Date().toISOString().replace(/\.\d{3}Z$/, "Z"),
    data: (dataRef ?? "").trim() || fileName
  };
  if ((prediction ?? "").trim()) {
    body.prediction = (prediction ?? "").trim();
  }

  const digest = crypto.createHash("sha256").update(canonicalJson(body), "utf8").digest("hex");
  const seal = { ...body, sha256: digest };

  const outPath = path.join(path.dirname(filePath), `${sanitizeName(name.trim())}.seal.json`);
  if (fs.existsSync(outPath)) {
    const overwrite = await vscode.window.showWarningMessage(
      `Seal already exists: ${outPath}. Overwrite?`,
      { modal: true },
      "Overwrite"
    );
    if (overwrite !== "Overwrite") {
      return;
    }
  }

  fs.writeFileSync(outPath, JSON.stringify(seal, null, 2) + "\n", "utf8");
  const sealUri = vscode.Uri.file(outPath);
  const opened = await vscode.workspace.openTextDocument(sealUri);
  await vscode.window.showTextDocument(opened, { preview: false });
  output.appendLine(`Created seal: ${outPath}`);
  output.appendLine(`SHA-256: ${digest}`);
  void vscode.window.showInformationMessage(`LedgerWell: seal written (${path.basename(outPath)}).`);
}

function sanitizeName(name: string): string {
  const cleaned = name.replace(/[^A-Za-z0-9._-]+/g, "_").replace(/^_+|_+$/g, "");
  return cleaned || "seal";
}

async function inspectKernelSpec(context: vscode.ExtensionContext): Promise<void> {
  const bundled = context.asAbsolutePath(path.join("bundled", "KERNEL_SPEC.md"));
  let specText = "";
  if (isFile(bundled)) {
    specText = fs.readFileSync(bundled, "utf8");
  } else {
    const folder = await pickBundleFolder(false);
    if (folder) {
      const wsSpec = path.join(folder.uri.fsPath, "lean-attestation", "KERNEL_SPEC.md");
      if (isFile(wsSpec)) {
        specText = fs.readFileSync(wsSpec, "utf8");
      }
    }
  }

  const md = buildKernelSpecView(specText);
  const doc = await vscode.workspace.openTextDocument({ language: "markdown", content: md });
  await vscode.window.showTextDocument(doc, { preview: false });
  await vscode.commands.executeCommand("markdown.showPreview", doc.uri);
}

function buildKernelSpecView(specText: string): string {
  const header = `# LedgerWell Fail-Closed Boundary Spec

This view explains the LedgerWell verdict/boundary rules that make verification fail closed.
It is derived from the bundle's \`lean-attestation/KERNEL_SPEC.md\` (recorded engine behavior; not a formal proof).

## Why fail-closed matters

A fail-open system treats missing or ambiguous evidence as acceptable and keeps going.
Critical authorization/parser bugs often come from that shape: an unchecked condition, a default-allow path, or a parser that accepts malformed structure.
LedgerWell's boundary rules go the other way: when evidence is missing, residual structure is real, or the model is unseparated from a null, the engine refuses to issue a consumable certificate.

## Boundary / verdict rules

| Condition | Verdict / boundary | Meaning | Fail-closed effect |
|---|---|---|---|
| No \`predicted_B\` supplied | \`NO-RECEIPT\` | No predicted floor was committed for the certificate to consume. | Prevents an ungrounded number from being treated as a certified floor. |
| P4 structure detector false (\`z > 6\`, residual carries recoverable structure) | \`P4-REFUSED\` / downgrade to \`CALIBRATE\` | The residual is not structureless; the model class is hiding signal. | Blocks certification on a broken model class even when the fit looks precise. |
| Fitted \`B <= 0\` | \`FLOOR-AT-ZERO\` | No positive floor exists under the fit. | Refuses a floor claim when the boundary is non-positive. |
| Whole CI below zero | \`CI-NEGATIVE\` | Even the interval does not support a non-negative floor. | Refuses a consumable floor when uncertainty is entirely on the wrong side. |
| No usable fit / degenerate axis (e.g. \`B < 0\`, degenerate curvature axis) | \`THRESHOLD-REQUIRED\` | The model cannot support a floor decision. | Routes to calibration/measurement instead of emitting a certificate. |
| \`B_ci lower >= tau^2\` and anti-TBC not separated | \`CERTIFIED-NO\` (unseparated conversion) | The number clears the threshold but conversion is not separated from shuffle null. | Distinguishes a real floor from an unseparated conversion; no pass-through. |
| \`B_ci lower >= tau^2\` with separation | \`CERTIFIED-NO\` (real floor above tau) | Robustly above tau under the stated gate. | Still a refusal to certify below tau; the boundary is explicit. |
| CI straddles tau | \`CRITICAL-POINT\` | Evidence is mixed around the threshold. | Forces a route/measurement decision, not silent acceptance. |
| Predicted floor within declared band (E233) | \`OK\` boundary + E233 note | Predicted floor matches fitted floor within the declared band. | A consumable boundary is issued only with an explicit declared band. |

## P4 gate (model-class validity)

- Structure detector: \`|corr(resid, 1/w^2)|\` against a shuffle null gives z. \`z > 4\` uncertain, \`z > 6\` false ("residual carries recoverable structure").
- Window invariance: refit on low-w and high-w halves; drift beyond the CI half-width is a window artifact (context).
- Anti-TBC: fitted A must sit above the shuffle-null gate (\`null_level + 2*sd\`); otherwise conversion is not separated from the null.

## How this maps to the verifier

The VS Code command \`LedgerWell: Verify Proof Bundle\` checks that seals and signed receipts are internally consistent and untampered.
It does not re-run the engine and does not decide trust-anchor publication status.
A valid signature means the receipt was not altered; the verdict inside the receipt still carries its fail-closed meaning (\`NO-RECEIPT\`, \`CALIBRATE\`, \`CERTIFIED-NO\`, etc.).

## Source spec (from bundle)

`;
  const body = specText && specText.trim().length > 0
    ? specText.trim()
    : "_KERNEL_SPEC.md was not found in the extension bundle or the open workspace._";
  return header + "\n```text\n" + body + "\n```\n";
}
