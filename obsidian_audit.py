#!/usr/bin/env python3
"""
OBSIDIAN-AUDIT // Static Application Security Testing (SAST),
Python AST Taint-Flow Analyzer, High-Entropy Secret Scanner & CycloneDX SBOM Auditor.
"""

from __future__ import annotations

import argparse
import ast
import html
import json
import math
import os
import re
import sys
import uuid
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime, timezone
from typing import Dict, List, Optional, Set, Tuple


@dataclass
class SecurityFinding:
    finding_id: str
    severity: str
    cwe: str
    category: str
    file: str
    line: int
    message: str
    snippet: str = ""


# ---------------------------------------------------------------------------
# High-Entropy & Pattern Secret Scanner (CWE-798)
# ---------------------------------------------------------------------------

SECRET_PATTERNS: List[Tuple[str, str, re.Pattern]] = [
    ("AWS_ACCESS_KEY", "CRITICAL", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("GITHUB_PAT", "CRITICAL", re.compile(r"\b(?:ghp|gho|ghu|ghs)_[A-Za-z0-9]{36}\b")),
    ("PRIVATE_KEY_PEM", "CRITICAL", re.compile(r"-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----")),
    ("JWT_HARDCODED", "HIGH", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
    ("GENERIC_API_SECRET", "HIGH", re.compile(r"""(?i)(?:api[_-]?(?:key|secret)|secret[_-]?key|secret|password|token)\s*[:=]\s*['"]([A-Za-z0-9/+_=.-]{20,})['"]""")),
]


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    counts = Counter(s)
    n = len(s)
    return -sum((c / n) * math.log2(c / n) for c in counts.values())


def scan_secrets_in_text(text: str, filepath: str, start_idx: int = 1) -> List[SecurityFinding]:
    findings: List[SecurityFinding] = []
    seq = start_idx
    for lineno, line in enumerate(text.splitlines(), 1):
        for name, sev, pat in SECRET_PATTERNS:
            m = pat.search(line)
            if not m:
                continue
            if name == "GENERIC_API_SECRET":
                token = m.group(1)
                if shannon_entropy(token) < 3.6:
                    continue
            findings.append(SecurityFinding(
                finding_id=f"OBS-{seq:04d}",
                severity=sev,
                cwe="CWE-798",
                category=f"SECRET_{name}",
                file=filepath,
                line=lineno,
                message=f"Potential hardcoded credential ({name}) detected",
                snippet=line.strip()[:100],
            ))
            seq += 1
    return findings


# ---------------------------------------------------------------------------
# Python AST Taint-Flow SAST Engine (CWE-78, CWE-89, CWE-94, CWE-502, CWE-327)
# ---------------------------------------------------------------------------

TAINT_SOURCES: Set[str] = {"input", "getenv", "argv", "args", "form", "json", "params", "query", "cookies"}
WEAK_HASHES: Set[str] = {"md5", "sha1"}


class PythonASTAuditor(ast.NodeVisitor):
    """Intra-procedural taint propagation and dangerous-sink AST verifier."""

    def __init__(self, filepath: str, lines: List[str]) -> None:
        self.filepath = filepath
        self.lines = lines
        self.tainted_vars: Set[str] = set()
        self.findings: List[SecurityFinding] = []
        self._seq = 0

    def _add(self, node: ast.AST, sev: str, cwe: str, cat: str, msg: str) -> None:
        self._seq += 1
        lineno = getattr(node, "lineno", 1)
        snippet = self.lines[lineno - 1].strip()[:100] if 0 < lineno <= len(self.lines) else ""
        self.findings.append(SecurityFinding(
            finding_id=f"AST-{self._seq:04d}",
            severity=sev, cwe=cwe, category=cat,
            file=self.filepath, line=lineno, message=msg, snippet=snippet,
        ))

    def _expr_is_tainted(self, node: Optional[ast.AST]) -> bool:
        if node is None:
            return False
        for child in ast.walk(node):
            if isinstance(child, ast.Name) and child.id in self.tainted_vars:
                return True
            if isinstance(child, ast.Call):
                fn = self._call_name(child.func)
                if fn.split(".")[-1] in TAINT_SOURCES:
                    return True
            if isinstance(child, ast.Attribute) and child.attr in TAINT_SOURCES:
                return True
        return False

    @staticmethod
    def _call_name(func: ast.AST) -> str:
        if isinstance(func, ast.Name):
            return func.id
        if isinstance(func, ast.Attribute):
            return f"{PythonASTAuditor._call_name(func.value)}.{func.attr}"
        return ""

    def visit_Assign(self, node: ast.Assign) -> None:
        if self._expr_is_tainted(node.value):
            for tgt in node.targets:
                if isinstance(tgt, ast.Name):
                    self.tainted_vars.add(tgt.id)
        self.generic_visit(node)

    def visit_Call(self, node: ast.Call) -> None:
        fn = self._call_name(node.func)
        short = fn.split(".")[-1]

        # CWE-94: Code Injection via eval/exec
        if short in ("eval", "exec"):
            tainted = any(self._expr_is_tainted(a) for a in node.args)
            self._add(
                node,
                "CRITICAL" if tainted else "HIGH",
                "CWE-94",
                "TAINT_CODE_INJECTION" if tainted else "DANGEROUS_EVAL",
                f"{'Tainted input reaches' if tainted else 'Unsafe call to'} {fn}()",
            )

        # CWE-78: OS Command Injection
        if fn in ("os.system", "os.popen") or (
            short in ("run", "Popen", "call", "check_output")
            and any(k.arg == "shell" and isinstance(k.value, ast.Constant) and k.value.value is True for k in node.keywords)
        ):
            tainted = any(self._expr_is_tainted(a) for a in node.args)
            self._add(
                node,
                "CRITICAL" if tainted else "HIGH",
                "CWE-78",
                "OS_COMMAND_INJECTION",
                f"{'Tainted command passed to' if tainted else 'Shell execution sink:'} {fn}()",
            )

        # CWE-502: Insecure Deserialization
        if fn in ("pickle.loads", "pickle.load", "yaml.load"):
            if fn != "yaml.load" or not any(k.arg == "Loader" for k in node.keywords):
                self._add(node, "HIGH", "CWE-502", "INSECURE_DESERIALIZATION", f"Unsafe deserialization via {fn}()")

        # CWE-89: SQL Injection via dynamic string formatting in execute()
        if short == "execute" and node.args:
            arg0 = node.args[0]
            if isinstance(arg0, (ast.JoinedStr, ast.BinOp)) or self._expr_is_tainted(arg0):
                self._add(node, "CRITICAL", "CWE-89", "SQL_INJECTION_SINK", "Dynamic/tainted SQL query passed to execute(); use parameterized queries")

        # CWE-327: Weak Cryptographic Hash
        if fn in ("hashlib.md5", "hashlib.sha1") or short in WEAK_HASHES:
            self._add(node, "MEDIUM", "CWE-327", "WEAK_CRYPTO_HASH", f"Weak hash primitive {fn}() — prefer SHA-256 or BLAKE2b")

        self.generic_visit(node)


def audit_python_source(code: str, filepath: str) -> List[SecurityFinding]:
    try:
        tree = ast.parse(code, filename=filepath)
    except SyntaxError:
        return []
    auditor = PythonASTAuditor(filepath, code.splitlines())
    auditor.visit(tree)
    return auditor.findings


# ---------------------------------------------------------------------------
# CycloneDX-Style SBOM Generator
# ---------------------------------------------------------------------------

def generate_sbom(root_dir: str) -> Dict[str, object]:
    components: List[Dict[str, str]] = []
    for dirpath, dirnames, filenames in os.walk(root_dir):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__", ".venv")]
        if "requirements.txt" in filenames:
            p = os.path.join(dirpath, "requirements.txt")
            with open(p, "r", encoding="utf-8", errors="ignore") as f:
                for line in f:
                    line = line.strip()
                    if not line or line.startswith("#"):
                        continue
                    parts = re.split(r"[=<>!~]+", line, maxsplit=1)
                    components.append({
                        "type": "library",
                        "ecosystem": "pypi",
                        "name": parts[0].strip(),
                        "version": parts[1].strip() if len(parts) > 1 else "unpinned",
                    })
        if "package.json" in filenames:
            p = os.path.join(dirpath, "package.json")
            try:
                pkg = json.load(open(p, "r", encoding="utf-8"))
                for sec in ("dependencies", "devDependencies"):
                    for name, ver in (pkg.get(sec) or {}).items():
                        components.append({"type": "library", "ecosystem": "npm", "name": name, "version": str(ver)})
            except Exception:
                pass
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "metadata": {"timestamp": datetime.now(timezone.utc).isoformat(), "tool": "obsidian-audit"},
        "components": components,
    }


def scan_directory(target: str) -> Tuple[List[SecurityFinding], Dict[str, object]]:
    findings: List[SecurityFinding] = []
    exts = {".py", ".js", ".ts", ".sh", ".env", ".yml", ".yaml", ".json", ".swift"}
    for dirpath, dirnames, filenames in os.walk(target):
        dirnames[:] = [d for d in dirnames if d not in (".git", "node_modules", "__pycache__", ".venv")]
        for fn in filenames:
            _, ext = os.path.splitext(fn)
            if ext.lower() not in exts:
                continue
            full = os.path.join(dirpath, fn)
            rel = os.path.relpath(full, target)
            try:
                with open(full, "r", encoding="utf-8", errors="ignore") as f:
                    text = f.read()
            except OSError:
                continue
            findings.extend(scan_secrets_in_text(text, rel, start_idx=len(findings) + 1))
            if ext.lower() == ".py":
                findings.extend(audit_python_source(text, rel))
    sbom = generate_sbom(target)
    return findings, sbom


def render_html_dossier(findings: List[SecurityFinding], sbom: Dict[str, object], out_path: str) -> None:
    sev_counts = Counter(f.severity for f in findings)
    rows = "\n".join(
        f"<tr class='{f.severity}'><td>{html.escape(f.finding_id)}</td><td>{html.escape(f.severity)}</td>"
        f"<td>{html.escape(f.cwe)}</td><td>{html.escape(f.category)}</td>"
        f"<td>{html.escape(f.file)}:{f.line}</td><td>{html.escape(f.message)}<br/><code>{html.escape(f.snippet)}</code></td></tr>"
        for f in findings
    ) or "<tr><td colspan='6'>ZERO VULNERABILITIES DETECTED</td></tr>"
    doc = f"""<!DOCTYPE html>
<html><head><meta charset="utf-8"/><title>OBSIDIAN-AUDIT // Security Dossier</title>
<style>
body{{background:#020604;color:#d6ffe6;font-family:"SF Mono",Menlo,monospace;padding:24px;}}
h1{{color:#00ff78;letter-spacing:2px;font-size:20px;}} .sub{{color:#00f0ff;font-size:12px;margin-bottom:18px;}}
table{{width:100%;border-collapse:collapse;font-size:12px;border:1px solid #0d4a2d;}}
th,td{{padding:9px 10px;border-bottom:1px solid #092c1b;text-align:left;vertical-align:top;}}
th{{background:#041a0f;color:#00f0ff;}}
tr.CRITICAL td:nth-child(2){{color:#ff4066;font-weight:700;}} tr.HIGH td:nth-child(2){{color:#ffc400;font-weight:700;}}
code{{color:#7dffb8;font-size:11px;}}
</style></head><body>
<h1>OBSIDIAN-AUDIT // SAST &amp; SUPPLY-CHAIN SECURITY DOSSIER</h1>
<div class="sub">CRITICAL: {sev_counts['CRITICAL']} · HIGH: {sev_counts['HIGH']} · MEDIUM: {sev_counts['MEDIUM']} · SBOM COMPONENTS: {len(sbom['components'])}</div>
<table><thead><tr><th>ID</th><th>SEV</th><th>CWE</th><th>CATEGORY</th><th>LOCATION</th><th>DETAIL</th></tr></thead>
<tbody>{rows}</tbody></table></body></html>"""
    with open(out_path, "w", encoding="utf-8") as f:
        f.write(doc)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Obsidian-Audit — AST Taint SAST, Secret Scanner & SBOM Auditor")
    parser.add_argument("target", nargs="?", default=".", help="Directory to audit")
    parser.add_argument("--html", help="Write Matrix HTML security dossier to file")
    parser.add_argument("--sbom", help="Write CycloneDX SBOM JSON to file")
    parser.add_argument("--json", action="store_true", help="Emit JSON output")
    args = parser.parse_args(argv)

    findings, sbom = scan_directory(args.target)
    if args.html:
        render_html_dossier(findings, sbom, args.html)
    if args.sbom:
        with open(args.sbom, "w", encoding="utf-8") as f:
            json.dump(sbom, f, indent=2)
    if args.json:
        print(json.dumps({"findings": [asdict(f) for f in findings], "sbom": sbom}, indent=2))
    else:
        sev = Counter(f.severity for f in findings)
        print(f"\033[38;2;0;255;120mOBSIDIAN-AUDIT v2.0 // AST TAINT SAST · SECRET SCANNER · CYCLONEDX SBOM\033[0m")
        print(f"Target: {os.path.abspath(args.target)} | Findings: {len(findings)} (CRIT:{sev['CRITICAL']} HIGH:{sev['HIGH']} MED:{sev['MEDIUM']}) | SBOM pkgs: {len(sbom['components'])}")
        for f in findings[:25]:
            print(f"  [{f.severity:8s} · {f.cwe}] {f.file}:{f.line} — {f.message}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
