# OBSIDIAN-AUDIT

> **Static Application Security Testing (SAST), Python AST Taint-Flow Analyzer, High-Entropy Credential Scanner & CycloneDX SBOM Auditor** — with a Matrix terminal HUD and dark-mode HTML Security Dossier.

```mermaid
flowchart LR
    Repo["Source Tree"] --> AST["Python AST Taint-Flow Engine (CWE-78/89/94/327/502)"]
    Repo --> Sec["Regex + Shannon Entropy Secret Scanner (CWE-798)"]
    Repo --> SBOM["CycloneDX 1.5 SBOM Extractor"]
    AST & Sec & SBOM --> Out["Matrix CLI HUD / JSON / HTML Security Dossier"]
```

## Capabilities

- **Intra-Procedural AST Taint Propagation**: Tracks untrusted input sources (`input`, `sys.argv`, `request.*`, `os.getenv`) into high-risk sinks (`eval`, `exec`, `os.system`, `subprocess(..., shell=True)`, dynamic SQL `execute()`, `pickle.loads`, `yaml.load`, weak hashes).
- **Shannon Entropy Secret Detection**: Flags AWS keys, GitHub PATs, PEM private keys, hardcoded JWTs, and high-entropy credential assignments while filtering low-entropy false positives.
- **CycloneDX 1.5 SBOM Generation**: Extracts dependency manifests (`requirements.txt`, `package.json`) into CycloneDX-format JSON.
- **Matrix HTML Security Dossier**: Exports an interactive dark-mode security report (`--html report.html`).

## Quick Start

```bash
# Audit any codebase directory
python3 obsidian_audit.py /path/to/repo

# Generate a Matrix HTML dossier + CycloneDX SBOM
python3 obsidian_audit.py . --html dossier.html --sbom sbom.cdx.json

# Run unit tests
python3 -m unittest -v
```

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v2.5.0`** | `2026-04` | Added CycloneDX 1.5 SBOM component-hash enrichment, expanded CWE-502/94 taint sinks, and refreshed Matrix HTML security dossier. |
| **`v2.1.0`** | `2025-03` | Implemented Shannon entropy API-key/secret scanner with allowlist suppression and line-level remediation snippets. |
| **`v1.6.0`** | `2023-12` | Added CycloneDX 1.5 SBOM export (`--sbom`) and self-contained dark Matrix HTML executive dossier (`--html`). |
| **`v1.0.0`** | `2022-07` | First stable release: intra-procedural Python AST taint-flow analyzer covering CWE-78, CWE-89, CWE-94, CWE-327, and CWE-502. |
| **`v0.5.0`** | `2021-05` | Added call-graph variable assignment tracking for unsanitized SQL/subprocess sinks. |
| **`v0.1.0`** | `2020-06` | Initial Python `ast` static security linter checking unsafe `eval`/`exec`/`pickle` calls. |

## License

MIT
