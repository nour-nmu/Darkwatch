# Dark Watch

Backend for Dark Watch, an AI-powered dark web monitoring and external attack
surface management (EASM) platform. This repository holds the vulnerability
intelligence pipeline first: Vers fingerprints → CPE → local NVD-synced
knowledge base → candidate CVEs → CAVIE applicability → risk score → report.

Vers (the fingerprinting tool) lives in its own repository and is called as an
external tool.
