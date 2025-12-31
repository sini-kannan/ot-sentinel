# OT Sentinel: Industrial Vulnerability Scanner & Drift Detection

![Python](https://img.shields.io/badge/Python-3.10%2B-blue?style=for-the-badge&logo=python)
![Go](https://img.shields.io/badge/Go-1.21%2B-00ADD8?style=for-the-badge&logo=go)
![Security](https://img.shields.io/badge/Policy-NIST%20800--82-red?style=for-the-badge)
![License](https://img.shields.io/badge/License-MIT-green?style=for-the-badge)

**A high-performance, hybrid security auditing engine for Critical Infrastructure and Industrial Control Systems (ICS/OT).**

---

## The Mission
Modern industrial environments (factories, power plants, water treatment) rely on legacy protocols like Modbus and S7Comm that lack built-in security. **OT Sentinel** bridge this gap by providing:
1.  **Passive Discovery**: Identifying assets without disrupting sensitive PLC logic.
2.  **Configuration Drift Detection**: Catching unauthorized firmware changes or logic modifications—a common precursor to cyber-physical attacks.
3.  **Vulnerability Mapping**: Automatically correlating discovered assets with the NVD/CVE database.

## Hybrid Architecture (Master's Level Design)
This project intentionally uses a polyglot approach to solve the unique challenges of OT security:

*   **Pulse (The Scanner - Golang)**: 
    *   **Why Go?** High-concurrency worker pools and low-level networking primitives allow for rapid network discovery with minimal jitter.
    *   **Features**: Custom protocol probers for Modbus/TCP, S7Comm identification, and concurrent target orchestration.
*   **Sentinel (The Analyzer - Python)**:
    *   **Why Python?** Rich ecosystem for data analysis, Pydantic for strict schema validation, and professional reporting libraries.
    *   **Features**: Drift detection logic, NIST 800-82 compliance mapping, and a premium **Glassmorphic Web Dashboard**.

## Key Features
- **Protocol Deep Probing**: Goes beyond port scanning to extract device identity (Vendor, Model, Firmware) directly from OT payloads.
- **Drift Intelligence**: Compares live environment state against a "Gold Standard" baseline to detect evasion tactics.
- **Interactive Visualization**: A state-of-the-art dashboard built with Chart.js for real-time risk assessment.
- **Academic Standards**: Fully type-hinted code, modular strategy patterns, and structured logging.

## Quick Start

### Prerequisites
- **Python 3.10+**
- **Go 1.21+**

### Installation
```bash
# Install Python dependencies
pip install -r requirements.txt

# Build the scanner (Requires Go)
make build
```

### The "Recruiter Demo"
See the full power of the tool (CLI + Web Dashboard) in one command:
```bash
python main.py --demo --dashboard
```

## Compliance Alignment
The scanning and auditing logic is mapped against:
- **NIST SP 800-82**: Guide to Industrial Control Systems (ICS) Security.
- **IEC 62443**: Security for industrial automation and control systems.

---

## Author
**Sini Kannan**  
*MSc in Cybersecurity student at IMT Atlantique*  
*Focus: ICPS Security & DevSecOps*
