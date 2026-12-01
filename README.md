NEXARIS — Cyber Defense Platform

Observe. Detect. Investigate. Defend.

NEXARIS is a Windows-oriented network traffic analysis and defensive security monitoring platform built primarily with Python.

The project combines packet capture, protocol analysis, network telemetry, security-event processing, investigation workflows, reporting, and desktop interfaces.

«Project status: Personal development project / Work in Progress (WIP). Features and interfaces are evolving. Generated detections should not be treated as proof of compromise. Always validate findings against the underlying telemetry.»

Project Highlights

- Live network packet capture and offline PCAP replay and analysis.
- Packet and protocol analysis: TCP, TLS, QUIC, ARP, IPv6, and application metadata.
- Flow, host, process, and traffic statistics.
- Configurable traffic filters and behavioral baselines.
- Security-event analysis, correlation, risk scoring, and alert workflows.
- Investigation timelines, graphs, cases, evidence references, and reports.
- Local HTTP API for communication between the Python engine and desktop clients.
- Privacy-oriented configuration options, including disabled payload storage by default in the example configuration.

The exact capabilities available depend on the selected network interface, configuration, operating system, and capture permissions.

Desktop Interfaces

NEXARIS currently includes two desktop interface implementations.

1. Python Workbench

- Python 3.13
- PySide6
- pyqtgraph
- Launcher: "NEXARIS_LAUNCHER.py"
- Main UI implementation: "app/"

2. C# WPF Desktop

- C# / WPF
- .NET 10 for Windows
- Project: "desktop/NEXARIS.Desktop/"
- Solution: "desktop/NEXARIS.Desktop.sln"

The WPF client communicates with the local Python API at "127.0.0.1:8765" and can start the Python API process when needed.

Both interfaces use the Python-based monitoring components. They are separate desktop clients, not independent packet-analysis engines.

Requirements

- Windows 10/11.
- Python 3.13.
- Npcap for live packet capture on Windows.
- .NET 10 SDK to build and run the WPF client.
- Administrator privileges may be required for live packet capture, depending on the network adapter and system configuration.

Offline PCAP analysis does not require live packet capture.

Installation and Setup

Python Workbench

Open PowerShell in the repository directory.

Create and activate a virtual environment:

py -3.13 -m venv .venv
.\.venv\Scripts\Activate.ps1

Install dependencies:

python -m pip install --upgrade pip
pip install -r requirements.txt
pip install -r requirements-workbench.txt

Start the Python Workbench:

python NEXARIS_LAUNCHER.py

Alternatively, use the launcher script:

.\START_NEXARIS.bat

C# WPF Desktop

First complete the Python Workbench setup and install the .NET 10 SDK for Windows.

Start the WPF client:

.\START_NEXARIS_WPF.bat

Alternatively, launch the solution directly:

dotnet run --project .\desktop\NEXARIS.Desktop\NEXARIS.Desktop.csproj

The WPF client expects the local Python API to be available at:

http://127.0.0.1:8765

Configuration and Privacy

- "config.example.json" provides an example configuration.
- The application may create local configuration, database, audit, and runtime files when launched.
- Keep machine-specific configuration and runtime data out of version control.
- Review privacy settings before capturing network traffic.
- Packet captures and logs may contain sensitive network metadata.

Never commit real PCAP files, database files, local logs, access tokens, API keys, or personal network information.

Repository Structure

NEXARIS/
├── app/                       # Python Workbench and UI components
├── core/                      # Shared contracts and core definitions
├── desktop/                   # C# WPF desktop client and solution
├── forensics/                 # Forensic-related components
├── host/                      # Host intelligence components
├── lab/                       # Lab-related components
├── network/                   # Network analysis components
├── reports/                   # Reporting components
├── response/                  # Response workflow components
├── rules/                     # Detection and behavioral rules
├── security/                  # Security analysis components
├── tests/                     # Automated tests
├── main.py                    # Python engine/API entry point
├── NEXARIS_LAUNCHER.py        # Python Workbench launcher
├── config.example.json       # Example configuration
├── requirements.txt          # Core Python dependencies
└── requirements-workbench.txt # Python UI dependencies

Testing

Install the dependencies required by the test suite, then run:

py -3.13 -m pytest -q

Test results should be reported only for the exact commit and environment in which the tests were executed.

No passing-test claim is made by this README.

Responsible Use

Use NEXARIS only on networks and systems you own or are explicitly authorized to monitor.

Follow applicable laws, organizational policies, and privacy requirements.

The project is intended for defensive monitoring, learning, and authorized troubleshooting.

License and Source Availability

This repository is public for viewing and evaluation.

All rights reserved. No license is granted to use, copy, modify, distribute, sublicense, or create derivative works from this code, except where applicable law grants rights that cannot be excluded.

See ""LICENSE"" (LICENSE).

Third-party dependencies remain subject to their own licenses and terms.

Disclaimer

NEXARIS is provided for educational and defensive purposes, without warranty.

It is not a substitute for a professionally managed security monitoring system or an independent incident-response process.
