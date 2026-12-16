import * as vscode from 'vscode';
import { exec } from 'child_process';
import * as path from 'path';

let globalFindings: any[] = [];
let warningsVisible = true;

function getFindingFilePath(finding: any): string | undefined {
    const filePath = finding.file_path || finding.path;
    if (!filePath) return undefined;

    if (path.isAbsolute(filePath)) {
        return filePath;
    }

    const workspaceRoot = vscode.workspace.workspaceFolders?.[0]?.uri.fsPath;
    return workspaceRoot ? path.join(workspaceRoot, filePath) : undefined;
}

function getFindingLines(finding: any): { startLine: number; endLine: number } {
    const startLine = Math.max(0, (Number(finding.line) || 1) - 1);
    const endLine = Math.max(
        startLine,
        (Number(finding.endLine) || startLine + 1) - 1
    );
    return { startLine, endLine };
}

// Helper function for marking the vulnerable files with a '!' and making the file names yellow
class VulnerabilityDecorationProvider implements vscode.FileDecorationProvider {
    
    private _onDidChange = new vscode.EventEmitter<vscode.Uri | vscode.Uri[] | undefined>();
    readonly onDidChangeFileDecorations = this._onDidChange.event;

    refresh() {
        this._onDidChange.fire(undefined);
    }

    provideFileDecoration(uri: vscode.Uri): vscode.FileDecoration | undefined {
        if (!warningsVisible || globalFindings.length === 0) return undefined;

        const fsPath = uri.fsPath;

        const hasIssues = globalFindings.some(finding => getFindingFilePath(finding) === fsPath);

        if (hasIssues) {
            return {
                badge: '!',
                color: new vscode.ThemeColor('editorWarning.foreground'),
                tooltip: 'Vulnerabilities detected by Explainify'
            };
        }

        return undefined;
    }
}


export function activate(context: vscode.ExtensionContext) {

    const outputChannel = vscode.window.createOutputChannel("Explainify Analyser");
    const diagnosticCollection = vscode.languages.createDiagnosticCollection("explainify");
    context.subscriptions.push(diagnosticCollection);

    const decorationProvider = new VulnerabilityDecorationProvider();
    context.subscriptions.push(vscode.window.registerFileDecorationProvider(decorationProvider));

    // Command for selecting the output directory 
    context.subscriptions.push(
        vscode.commands.registerCommand('explainify.selectOutputDir', async () => {
            const targets = [
                { label: 'User', target: vscode.ConfigurationTarget.Global },
                ...(vscode.workspace.workspaceFolders
                    ? [{ label: 'Workspace', target: vscode.ConfigurationTarget.Workspace }]
                    : [])
            ];

            const selected = await vscode.window.showQuickPick(targets, {
                placeHolder: 'Save the output folder in which settings scope?'
            });
            if (!selected) return;

            const picked = await vscode.window.showOpenDialog({
                canSelectFolders: true,
                canSelectFiles: false,
                canSelectMany: false,
                openLabel: 'Select output folder',
            });
            if (!picked) return;

            await vscode.workspace
                .getConfiguration('explainify')
                .update('outputDir', picked[0].fsPath, selected.target);
            vscode.window.showInformationMessage(
                `Output folder saved to ${selected.label} settings.`
            );
        })
    );

    // Command for pasting API key
    context.subscriptions.push(
        vscode.commands.registerCommand('explainify.setApiKey', async () => {
            const key = await vscode.window.showInputBox({ prompt: 'API key', password: true });
            if (key) await context.secrets.store('explainify.apiKey', key);
        })
    );

    const warningColor = new vscode.ThemeColor('editorWarning.foreground');
    const vulnerabilityDecorationType = vscode.window.createTextEditorDecorationType({
        overviewRulerColor: warningColor,
        overviewRulerLane: vscode.OverviewRulerLane.Right,
        after: {
            margin: '0 0 0 1em',
            textDecoration: 'none',
            fontWeight: 'bold',
            color: warningColor
        }
    });
    context.subscriptions.push(vulnerabilityDecorationType);

    context.subscriptions.push(
        vscode.commands.registerCommand('explainify.toggleWarnings', () => {
            warningsVisible = !warningsVisible;
            renderFindings(true);
            vscode.window.showInformationMessage(
                `Explainify warnings ${warningsVisible ? 'shown' : 'hidden'}.`
            );
        })
    );

    let disposable = vscode.commands.registerCommand('explainify.analyzeWorkspace', async () => {
        
        if (!vscode.workspace.workspaceFolders) {
            vscode.window.showErrorMessage('No project folder is open!');
            return;
        }
        const workspaceRoot = vscode.workspace.workspaceFolders[0].uri.fsPath;
        const scriptPath = path.join(context.extensionPath, 'scripts', 'analyze.py');

        const cfg = vscode.workspace.getConfiguration('explainify');
        const outputDir = cfg.get<string>('outputDir', path.join(workspaceRoot, '.explainify/runs'))
        const resolvedOutputDir = outputDir.replace('${workspaceFolder}', workspaceRoot)
        const settings = {
        semgrepConfig: cfg.get<string>('semgrep.config', 'auto'),
        semgrepInclude: cfg.get<string[]>('semgrep.include', []),
        semgrepExclude: cfg.get<string[]>('semgrep.exclude', []),
        severitySemgrep: cfg.get<string>('severity.semgrep', 'INFO'),
        severityAI: cfg.get<string>('severity.AI', 'INFO'),
        detailed: cfg.get<boolean>('explanation.detailed', true),
        level: cfg.get<string>('explanation.level', 'standard'),
        savePrompt: cfg.get<boolean>('savePrompt', false),
        outputDir: resolvedOutputDir,
        };
        const python = cfg.get<string>('pythonPath', 'python');
        const apiKey = await context.secrets.get('explainify.apiKey');

        if (!apiKey) {
            vscode.window.showErrorMessage('API key is not set. Please set it using the "Explainify: Set API Key" command.');
            return;
        }

        outputChannel.clear();
        outputChannel.show(true);
        outputChannel.appendLine(`Starting analysis on: ${workspaceRoot}`);

        vscode.window.withProgress({
            location: vscode.ProgressLocation.Notification,
            title: "Scanning project for vulnerabilities...",
            cancellable: true
        }, async (_progress, token) => {
            return new Promise<void>((resolve) => { 
                let cancelled = false;

                const pythonCommand = `${python} "${scriptPath}" "${workspaceRoot}"`;

                const child = exec(pythonCommand, { 
                    env: {
                        ...process.env,
                        LLM_API_KEY: apiKey,
                        EXPLAINIFY_CONFIG: JSON.stringify(settings)
                    }
                }, (error, stdout, stderr) => {
                    cancellationHandler.dispose();

                    if (error && !stdout) {
                        vscode.window.showErrorMessage("Analysis failed. Check Output panel.");
                        outputChannel.appendLine(`Execution Error: ${error.message}`);
                        resolve(); return;
                    }

                    try {
                        // The following code parses the JSON output with the explanations 
                        let findings: any[] = [];
                        let parsedSuccess = false;
                        let scanPos = 0;

                        while (scanPos < stdout.length) {
                            const firstOpen = stdout.indexOf('[', scanPos);
                            const firstBrace = stdout.indexOf('{', scanPos);
                            
                            let currentStart = -1;
                            if (firstOpen !== -1 && firstBrace !== -1) {
                                currentStart = Math.min(firstOpen, firstBrace);
                            } else if (firstOpen !== -1) {
                                currentStart = firstOpen;
                            } else if (firstBrace !== -1) {
                                currentStart = firstBrace;
                            }

                            if (currentStart === -1) break; 

                            const lastClose = stdout.search(/[\]\}][^\]\}]*$/);
                            
                            if (lastClose !== -1 && lastClose > currentStart) {
                                const potentialJson = stdout.substring(currentStart, lastClose + 1);
                                try {
                                    const rawFindings = JSON.parse(potentialJson);
                                    
                                    if (Array.isArray(rawFindings)) {
                                        findings = rawFindings;
                                    } else if (typeof rawFindings === 'object' && rawFindings !== null) {
                                        Object.entries(rawFindings).forEach(([filePathKey, issuesList]) => {
                                            if (Array.isArray(issuesList)) {
                                                const issuesWithPaths = issuesList.map((issue: any) => ({
                                                    ...issue,
                                                    file_path: filePathKey
                                                }));
                                                findings = findings.concat(issuesWithPaths);
                                            }
                                        });
                                    }
                                    
                                    if (findings.length > 0) {
                                        parsedSuccess = true;
                                        break;
                                    }
                                    parsedSuccess = true; 
                                } catch (e) { }
                            }
                            scanPos = currentStart + 1;
                        }

                        if (!parsedSuccess && stdout.trim().length > 0) {
                            throw new Error("Could not parse any valid JSON from output.");
                        }

                        globalFindings = findings;
                        renderFindings(true);

                        if (findings.length === 0) {
                            vscode.window.showInformationMessage("Project is clean.");
                            resolve();
                            return;
                        }

                        vscode.window.showInformationMessage(`Found ${findings.length} issues.`);
                        outputChannel.appendLine(`Analysis Complete.`);

                    } catch (e: any) {
                        outputChannel.appendLine(`Error: ${e.message}`);
                        outputChannel.appendLine(`Output: "${stdout}"`);
                    }
                    resolve();
                });

                child.stderr?.on('data', chunk => {
                    outputChannel.append(chunk.toString());
                });

                const cancellationHandler = token.onCancellationRequested(() => {
                    cancelled = true;
                    child.stdin?.write("CANCEL\n");
                    child.stdin?.end();
                });
            });
        });
    });

    vscode.window.onDidChangeActiveTextEditor(editor => {
        if (editor) {
            updateDecorations(editor);
        }
    }, null, context.subscriptions);

    vscode.workspace.onDidChangeTextDocument(event => {
        const changedFile = event.document.uri.fsPath;
        let findingsChanged = false;

        globalFindings.forEach(finding => {
            if (getFindingFilePath(finding) !== changedFile) return;

            const { startLine, endLine } = getFindingLines(finding);
            let lineShift = 0;
            let wasTouched = false;

            event.contentChanges.forEach(change => {
                const removedLines = change.range.end.line - change.range.start.line;
                const addedLines = change.text.split('\n').length - 1;
                const lineDelta = addedLines - removedLines;

                if (change.range.end.line < startLine) {
                    lineShift += lineDelta;
                } else if (
                    change.range.start.line <= endLine &&
                    change.range.end.line >= startLine
                ) {
                    wasTouched = true;
                }
            });

            if (lineShift !== 0 || wasTouched) {
                finding.line = startLine + lineShift + 1;
                if (finding.endLine !== undefined) {
                    finding.endLine = endLine + lineShift + 1;
                }
                if (wasTouched) {
                    finding.stale = true;
                }
                findingsChanged = true;
            }
        });

        if (findingsChanged) {
            renderFindings();
        }
    }, null, context.subscriptions);

    function renderFindings(refreshFileDecorations = false) {
        diagnosticCollection.clear();
        if (refreshFileDecorations) {
            decorationProvider.refresh();
        }

        if (warningsVisible) {
            const diagnosticMap = new Map<string, vscode.Diagnostic[]>();

            globalFindings.forEach(finding => {
                const filePath = getFindingFilePath(finding);
                if (!filePath) return;

                const fileUri = vscode.Uri.file(filePath);
                const { startLine, endLine } = getFindingLines(finding);
                const range = new vscode.Range(startLine, 0, endLine, 1000);
                const message = finding.vulnerability
                    ? String(finding.vulnerability)
                    : 'Security Vulnerability';
                const diagnostic = new vscode.Diagnostic(
                    range,
                    message,
                    vscode.DiagnosticSeverity.Warning
                );
                diagnostic.source = 'Explainify';

                const uriString = fileUri.toString();
                const diagnostics = diagnosticMap.get(uriString) ?? [];
                diagnostics.push(diagnostic);
                diagnosticMap.set(uriString, diagnostics);
            });

            diagnosticMap.forEach((diagnostics, uriString) => {
                diagnosticCollection.set(vscode.Uri.parse(uriString), diagnostics);
            });
        }

        vscode.window.visibleTextEditors.forEach(updateDecorations);
    }

    function updateDecorations(editor: vscode.TextEditor | undefined) {
        if (!editor) return;

        const currentFilePath = editor.document.uri.fsPath;
        const decorations: vscode.DecorationOptions[] = [];

        if (!warningsVisible) {
            editor.setDecorations(vulnerabilityDecorationType, decorations);
            return;
        }

        const fileFindings = globalFindings.filter(f => {
            return getFindingFilePath(f) === currentFilePath;
        });

        fileFindings.forEach(finding => {
            const { startLine, endLine } = getFindingLines(finding);
            const range = new vscode.Range(startLine, 0, endLine, 1000);
            const message = finding.vulnerability ? String(finding.vulnerability) : "Security Vulnerability";
            const staleNote = finding.stale ? ' (possibly stale: source changed since scan)' : '';
            const explanation = finding.ai_explanation
                ? String(finding.ai_explanation)
                : 'No explanation is available.';

            decorations.push({
                range: range,
                renderOptions: { after: { contentText: ` [${message}]` } },
                hoverMessage: new vscode.MarkdownString(`### AI Explanation${staleNote}:\n${explanation}`)
            });
        });

        editor.setDecorations(vulnerabilityDecorationType, decorations);
    }

    context.subscriptions.push(disposable);
}

export function deactivate() {}