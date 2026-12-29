# Changelog

All notable changes to **DIAGRAMIN** are documented in this file.

## [1.0.0] - 2026-12-29

### Added
- **100% Local Private 3D Architecture Studio**: Interactive 3D pastel SVG architecture renderer (`static/diagram3d.js`) featuring shaded 3D actor spheres, domain trays, beveled component cards, and obstacle-aware rounded orthogonal connectors.
- **Multi-Language Repository Analyzer & GitHub Cloner**: Supports any public or private GitHub repository (`https://github.com/<owner>/<repo>` or `<owner>/<repo>`) and local workspace directories across Python, C/C++, TypeScript/JavaScript, Go, Rust, C#, Java/Kotlin, Shell, HTML/CSS, and SQL.
- **Local OpenAI-Compatible LLM Architect (`127.0.0.1`)**: Automatic discovery of local `llama.cpp`, `Ollama`, `LM Studio`, or `vLLM` endpoints on loopback (`127.0.0.1`) for grounded 3D scene generation, executive architecture summaries, and custom diagram focus instructions.
- **100% Local Split-Pane Mermaid Live Studio**: Built-in live Mermaid editor (`static/vendor/mermaid.min.js`, `securityLevel: "strict"`) with real-time SVG preview, syntax validation, and local AI Mermaid rewrite co-pilot (`POST /api/mermaid/ai-edit`) — zero calls to `mermaid.live` or external CDNs.
- **Post-Quantum Cryptography (PQC) Hybrid Secret Vault**: Seals optional GitHub Personal Access Tokens locally at rest using NIST FIPS 203 `ML-KEM-768` + `X25519` hybrid KEM, `HKDF-SHA-384`, `AES-256-GCM`, and FIPS 204 `ML-DSA-65` + `Ed25519` composite signatures, paired with an automatic OPSEC Secret Shield that redacts `.env` and key files.
