"""
AegisKernel CLI: Static Security Auditor for AI Agent Codebases
Scans agent tools and workflows (static pattern checks) for unbounded shell, file and
network use, path traversals and subshell escapes, with zero external dependencies.
"""

import ast
import os
import sys
import argparse
from pathlib import Path

# ANSI colors
RED = "\033[91m"
GREEN = "\033[92m"
YELLOW = "\033[93m"
CYAN = "\033[96m"
BOLD = "\033[1m"
RESET = "\033[0m"

VULNERABILITY_RULES = {
    "SHELL_ESCAPE": {
        "calls": ["system", "popen", "call", "run", "Popen"],
        "modules": ["os", "subprocess"],
        "severity": "HIGH",
        "description": "Unshielded subshell execution allows prompt injection to execute arbitrary host commands.",
        "fix": "Wrap tool with @shield.protect_tool requiring Capability.SHELL_EXEC or use deterministic whitelist."
    },
    "REMOTE_CODE_EXEC": {
        "calls": ["eval", "exec"],
        "modules": [None],
        "severity": "CRITICAL",
        "description": "Dynamic code execution (eval/exec) inside agent tools bypasses Python namespace boundaries.",
        "fix": "Replace with Aegis capability-bounded runtime or sandboxed AST evaluator."
    },
    "PATH_TRAVERSAL": {
        "calls": ["open"],
        "modules": [None],
        "severity": "MEDIUM",
        "description": "Dynamic file open() without capability boundary may expose host .env or private keys.",
        "fix": "Use SecurityPolicy.strict(allowed_paths=['./workspace']) to confine file paths to a workspace."
    },
    "UNBOUNDED_FS_WRITE": {
        "calls": ["remove", "unlink", "rmdir", "rmtree"],
        "modules": ["os", "shutil", "pathlib"],
        "severity": "HIGH",
        "description": "Destructive filesystem call can wipe host files if hijacked by adversarial prompt.",
        "fix": "Restrict tool capability to Capability.FILE_READ or enforce protected write boundaries."
    }
}

class AgentSecurityVisitor(ast.NodeVisitor):
    def __init__(self, filepath):
        self.filepath = filepath
        self.findings = []
        self.has_aegis = False
        self.protected_functions = set()
        self.current_function = None
        # `from subprocess import call as sh` -> {"sh": ("subprocess", "call")}
        self.imported_aliases = {}

    def visit_Import(self, node):
        for alias in node.names:
            if "aegis" in alias.name:
                self.has_aegis = True
        self.generic_visit(node)

    def visit_ImportFrom(self, node):
        if node.module and "aegis" in node.module:
            self.has_aegis = True
        if node.module:
            for alias in node.names:
                self.imported_aliases[alias.asname or alias.name] = (node.module, alias.name)
        self.generic_visit(node)

    def visit_FunctionDef(self, node):
        # Check if function is decorated with @shield.protect_tool or @protect
        is_protected = False
        for decorator in node.decorator_list:
            if isinstance(decorator, ast.Attribute) and decorator.attr in ("protect_tool", "wrap"):
                is_protected = True
            elif isinstance(decorator, ast.Name) and "protect" in decorator.id.lower():
                is_protected = True
            elif isinstance(decorator, ast.Call):
                if isinstance(decorator.func, ast.Attribute) and decorator.func.attr in ("protect_tool", "wrap"):
                    is_protected = True
                elif isinstance(decorator.func, ast.Name) and "protect" in decorator.func.id.lower():
                    is_protected = True

        if is_protected:
            self.protected_functions.add(node.name)

        prev_func = self.current_function
        self.current_function = node.name
        self.generic_visit(node)
        self.current_function = prev_func

    def visit_Call(self, node):
        # If this call is inside a function that has @shield.protect_tool, it's contained!
        if self.current_function and self.current_function in self.protected_functions:
            self.generic_visit(node)
            return

        func_name = None
        module_name = None

        if isinstance(node.func, ast.Name):
            func_name = node.func.id
        elif isinstance(node.func, ast.Attribute):
            func_name = node.func.attr
            if isinstance(node.func.value, ast.Name):
                module_name = node.func.value.id

        # Resolve `from x import y` / `import y as z` back to its module, so
        # `from subprocess import call` is graded like `subprocess.call`.
        if isinstance(node.func, ast.Name) and func_name in self.imported_aliases:
            module_name, func_name = self.imported_aliases[func_name]

        for rule_id, rule in VULNERABILITY_RULES.items():
            if func_name in rule["calls"]:
                mod_match = False
                if None in rule["modules"] and module_name is None:
                    mod_match = True
                elif module_name in rule["modules"]:
                    mod_match = True

                if mod_match:
                    self.findings.append({
                        "file": self.filepath,
                        "line": node.lineno,
                        "rule": rule_id,
                        "severity": rule["severity"],
                        "call": f"{module_name + '.' if module_name else ''}{func_name}",
                        "desc": rule["description"],
                        "fix": rule["fix"]
                    })

        self.generic_visit(node)

def scan_directory(target_dir, ignore_dirs=None):
    if ignore_dirs is None:
        ignore_dirs = {".git", ".venv", "venv", "__pycache__", "node_modules", ".pytest_cache"}

    target_path = Path(target_dir).resolve()
    all_findings = []
    scanned_files = 0
    aegis_enabled_files = 0

    for root, dirs, files in os.walk(target_path):
        dirs[:] = [d for d in dirs if d not in ignore_dirs]
        for f in files:
            if f.endswith(".py"):
                scanned_files += 1
                filepath = Path(root) / f
                try:
                    with open(filepath, "r", encoding="utf-8", errors="ignore") as code_file:
                        tree = ast.parse(code_file.read(), filename=str(filepath))
                    visitor = AgentSecurityVisitor(str(filepath.relative_to(target_path)))
                    visitor.visit(tree)
                    if visitor.has_aegis:
                        aegis_enabled_files += 1
                    all_findings.extend(visitor.findings)
                except SyntaxError:
                    pass

    return scanned_files, aegis_enabled_files, all_findings

def generate_report(target_dir, scanned_files, aegis_files, findings, html_export=None):
    # A directory with nothing to parse gets no grade. Printing "A+ (100/100)"
    # for an empty scan is a false all-clear on a security tool.
    if scanned_files == 0:
        print(f"{YELLOW}No Python files found under {target_dir} — nothing to grade.{RESET}")
        return

    # Calculate Safety Score (0-100)
    score = 100
    for f in findings:
        if f["severity"] == "CRITICAL":
            score -= 25
        elif f["severity"] == "HIGH":
            score -= 15
        elif f["severity"] == "MEDIUM":
            score -= 8
    score = max(0, min(100, score))

    if score >= 90:
        grade = "A+"
        grade_color = GREEN
    elif score >= 75:
        grade = "B"
        grade_color = CYAN
    elif score >= 50:
        grade = "C"
        grade_color = YELLOW
    else:
        grade = "F (HIGH RISK)"
        grade_color = RED

    print("\n" + "=" * 70)
    print(f"{BOLD}🛡️  AegisKernel Agent Security Audit Scorecard{RESET}")
    print("=" * 70)
    print(f"Target Directory:      {target_dir}")
    print(f"Python Files Scanned:  {scanned_files}")
    print(f"Aegis Shielded Files:  {aegis_files}/{scanned_files}")
    print(f"Total Risk Findings:   {len(findings)}")
    print(f"Security Grade:        {grade_color}{BOLD}{grade}{RESET} ({score}/100)")
    print("-" * 70)

    if not findings:
        print(f"{GREEN}✅ No unshielded shell breakouts or dangerous file operations detected!{RESET}")
    else:
        print(f"{BOLD}{'SEVERITY':<10} {'LOCATION':<30} {'CALL':<15} {'DESCRIPTION'}{RESET}")
        print("-" * 70)
        for f in findings:
            sev_col = RED if f["severity"] in ("CRITICAL", "HIGH") else YELLOW
            loc = f"{f['file']}:{f['line']}"
            if len(loc) > 28:
                loc = "..." + loc[-25:]
            print(f"{sev_col}{f['severity']:<10}{RESET} {loc:<30} {CYAN}{f['call']:<15}{RESET} {f['desc'][:45]}...")

    print("=" * 70)
    print(f"To harden unshielded tools: {BOLD}pip install -e .{RESET} (from a git clone; not on PyPI)")
    print("Docs: https://github.com/adikshatriyag-crypto/aegis-kernel\n")

    if html_export:
        export_html(target_dir, scanned_files, score, grade, findings, html_export)

def export_html(target_dir, scanned_files, score, grade, findings, output_path):
    rows = ""
    for f in findings:
        badge_class = "danger" if f["severity"] in ("CRITICAL", "HIGH") else "warning"
        rows += f"""
        <tr>
            <td><span class="badge {badge_class}">{f['severity']}</span></td>
            <td><code>{f['file']}:{f['line']}</code></td>
            <td><code>{f['call']}</code></td>
            <td>{f['desc']}<br><small style="color:#64748b;">Fix: {f['fix']}</small></td>
        </tr>
        """

    html = f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<title>AegisKernel Security Audit Report</title>
<style>
    body {{ font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; background: #0f172a; color: #f8fafc; margin: 0; padding: 40px; }}
    .container {{ max-width: 960px; margin: 0 auto; background: #1e293b; border-radius: 12px; padding: 32px; box-shadow: 0 10px 25px rgba(0,0,0,0.5); border: 1px solid #334155; }}
    .header {{ display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid #334155; padding-bottom: 24px; margin-bottom: 24px; }}
    .title {{ font-size: 24px; font-weight: 700; color: #38bdf8; }}
    .grade-box {{ text-align: center; background: #0f172a; padding: 16px 24px; border-radius: 8px; border: 1px solid #334155; }}
    .grade {{ font-size: 32px; font-weight: 800; color: {'#4ade80' if score >= 75 else '#f87171'}; }}
    .meta {{ display: grid; grid-template-columns: repeat(3, 1fr); gap: 16px; margin-bottom: 28px; }}
    .card {{ background: #0f172a; padding: 16px; border-radius: 8px; border: 1px solid #334155; }}
    .card-label {{ font-size: 12px; color: #94a3b8; text-transform: uppercase; }}
    .card-value {{ font-size: 20px; font-weight: 700; margin-top: 4px; }}
    table {{ width: 100%; border-collapse: collapse; margin-top: 16px; }}
    th, td {{ padding: 12px; text-align: left; border-bottom: 1px solid #334155; font-size: 14px; }}
    th {{ background: #0f172a; color: #94a3b8; font-weight: 600; text-transform: uppercase; font-size: 12px; }}
    code {{ background: #0f172a; padding: 2px 6px; border-radius: 4px; font-family: monospace; color: #38bdf8; }}
    .badge {{ padding: 4px 8px; border-radius: 4px; font-size: 11px; font-weight: 700; }}
    .badge.danger {{ background: #7f1d1d; color: #fca5a5; }}
    .badge.warning {{ background: #78350f; color: #fde047; }}
    .footer {{ margin-top: 32px; text-align: center; color: #64748b; font-size: 13px; }}
</style>
</head>
<body>
<div class="container">
    <div class="header">
        <div>
            <div class="title">🛡️ AegisKernel Agent Security Audit</div>
            <div style="color: #94a3b8; font-size: 14px; margin-top: 4px;">Deterministic Capability & Path Boundary Checks</div>
        </div>
        <div class="grade-box">
            <div class="card-label">Security Grade</div>
            <div class="grade">{grade}</div>
            <div style="font-size: 12px; color: #94a3b8;">Score: {score}/100</div>
        </div>
    </div>

    <div class="meta">
        <div class="card">
            <div class="card-label">Files Scanned</div>
            <div class="card-value">{scanned_files}</div>
        </div>
        <div class="card">
            <div class="card-label">Vulnerabilities Detected</div>
            <div class="card-value">{len(findings)}</div>
        </div>
        <div class="card">
            <div class="card-label">Deterministic Protection</div>
            <div class="card-value">AegisKernel v0.6.1</div>
        </div>
    </div>

    <h3 style="margin-top: 24px;">Security Audit Findings</h3>
    <table>
        <thead>
            <tr>
                <th>Severity</th>
                <th>Location</th>
                <th>Vulnerable Call</th>
                <th>Description & Recommendation</th>
            </tr>
        </thead>
        <tbody>
            {rows if findings else '<tr><td colspan="4" style="text-align:center; padding: 24px; color: #4ade80;">No vulnerabilities found. Agent tools are protected.</td></tr>'}
        </tbody>
    </table>

    <div class="footer">
        Generated by AegisKernel Open Source Runtime &bull; <a href="https://github.com/adikshatriyag-crypto/aegis-kernel" style="color: #38bdf8;">github.com/adikshatriyag-crypto/aegis-kernel</a>
    </div>
</div>
</body>
</html>
"""
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(html)
    print(f"{GREEN}📄 HTML Audit Report exported to: {output_path}{RESET}")

def _utf8_console() -> None:
    """Windows consoles default to cp1252, which cannot encode the report glyphs."""
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass


def main():
    _utf8_console()
    parser = argparse.ArgumentParser(description="AegisKernel: Static Security Auditor for AI Agent Codebases")
    parser.add_argument("path", nargs="?", default=".", help="Target directory to audit (default: current directory)")
    parser.add_argument("--html", help="Path to export HTML audit report (e.g. audit.html)")
    args = parser.parse_args()

    if not os.path.isdir(args.path):
        print(f"{RED}error: not a directory: {args.path}{RESET}")
        raise SystemExit(2)

    scanned, aegis_files, findings = scan_directory(args.path)
    generate_report(args.path, scanned, aegis_files, findings, html_export=args.html)

if __name__ == "__main__":
    main()
