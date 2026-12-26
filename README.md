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

## License

MIT
