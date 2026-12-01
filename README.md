# NEXARIS — Cyber Defense Platform

**Observe. Detect. Investigate. Defend.**

NEXARIS is a Windows-oriented network traffic analysis and defensive security monitoring project built primarily with Python. It combines packet capture and protocol analysis with flow telemetry, security-event processing, investigation workflows, reporting, and desktop interfaces.

> **Project status:** Personal development project / work in progress. Features and interfaces are evolving. Do not treat generated detections as proof of compromise; validate findings against the underlying telemetry.

## Project highlights

- Live network packet capture and offline PCAP replay/analysis.
- Packet, TCP, TLS, QUIC, ARP, IPv6, and application-metadata analysis modules.
- Flow, host, process, and traffic statistics.
- Configurable filters and behavioral baselines.
- Security-event analysis, correlation, risk scoring, and alert workflows.
- Investigation timelines, graphs, cases, evidence references, and reports.
- Local HTTP API intended for communication between the Python engine and desktop clients.
- Privacy-oriented configuration options, including disabled payload storage by default in the example configuration.

The exact capabilities available depend on the selected interface, configuration, operating system, and capture permissions.

## Desktop interfaces

NEXARIS currently contains two desktop UI implementations:

### 1. Python Workbench

- Python 3.13
- PySide6
- pyqtgraph
- Entry point: `NEXARIS_LAUNCHER.py`
- Main UI implementation: `app/`

### 2. C# WPF Desktop

- C# / WPF
- .NET 10 for Windows
- Project: `desktop/NEXARIS.Desktop/`
- Solution: `desktop/NEXARIS.Desktop.sln`
- The WPF client communicates with the local Python API on `127.0.0.1:8765` and can start the Python API process when needed.

The two interfaces are included as separate clients over the Python-based monitoring components; they are not two independent packet-analysis engines.

## Requirements

- Windows 10/11 (the WPF client is Windows-only).
- Python 3.13.
- Npcap for live packet capture on Windows.
- .NET 10 SDK to build/run the WPF client.
- Administrator privileges may be required by Windows/Npcap for live capture, depending on the adapter and system configuration.

Offline PCAP analysis does not require capturing live traffic.

## Setup: Python Workbench

Open PowerShell in the repository directory:

```powershell
py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -r requirements-workbench.txt
```

Start the Python desktop interface:

```powershell
python NEXARIS_LAUNCHER.py
```

Alternatively, after dependencies are installed, use:

```powershell
.\START_NEXARIS.bat
```

## Setup: C# WPF Desktop

First complete the Python setup above. Then install the .NET 10 SDK for Windows and run:

```powershell
.\START_NEXARIS_WPF.bat
```

Or launch the solution directly:

```powershell
dotnet run --project .\desktop\NEXARIS.Desktop\NEXARIS.Desktop.csproj
```

The WPF client expects the Python API to be available locally. Its current client configuration targets `http://127.0.0.1:8765`.

## Configuration

- `config.example.json` is the documented starting point for local configuration.
- The application may create local configuration, database, audit, and runtime files when launched.
- Keep machine-specific configuration and runtime data out of version control.
- Review privacy settings before capturing traffic. Packet captures and logs may contain sensitive network metadata.

Do not commit real PCAP files, database files, local logs, access tokens, API keys, or personal network information.

## Repository layout

```text
NEXARIS/
├── app/                    # Python desktop Workbench and UI components
├── core/                   # Shared contracts and core definitions
├── desktop/                # C# WPF desktop client and solution
├── forensics/              # Forensic-related components
├── host/                   # Host intelligence components
├── lab/                    # Lab-related components
├── network/                # Network analysis components
├── reports/                # Reporting components
├── response/               # Response workflow components
├── rules/                  # Detection and behavioral rules
├── security/               # Security analysis components
├── tests/                  # Automated tests
├── main.py                 # Python engine/API entry point
├── NEXARIS_LAUNCHER.py     # Python Workbench launcher
├── config.example.json     # Example configuration
├── requirements.txt        # Core Python dependencies
└── requirements-workbench.txt # Python UI dependencies
```

## Testing

Install the dependencies required by the test suite, then run:

```powershell
py -3.13 -m pytest -q
```

Test results should be reported only for the exact commit and environment in which the tests were executed. No passing-test claim is made by this README.

## Responsible use

Use NEXARIS only on networks and systems you own or are explicitly authorized to monitor. Follow applicable laws, organizational policies, and privacy requirements. The project is intended for defensive monitoring, learning, and authorized troubleshooting.

## License and source availability

This repository is public for viewing and evaluation. **All rights reserved. No license is granted** to use, copy, modify, distribute, sublicense, or create derivative works from this code, except where applicable law grants rights that cannot be excluded. See [`LICENSE`](LICENSE).

Third-party dependencies remain subject to their own licenses and terms.

## Disclaimer

NEXARIS is provided for educational and defensive purposes, without warranty. It is not a substitute for a professionally managed security monitoring system or independent incident-response process.
