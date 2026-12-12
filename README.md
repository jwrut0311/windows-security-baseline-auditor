# Windows Security Baseline Auditor

A local GRC/ISSO compliance auditing utility using **PowerShell 7** for host baseline telemetry collection and **Python 3** for NIST SP 800-53 (Rev. 5) evaluation and POA&M CSV generation.

## NIST SP 800-53 Control Mappings
- **SC-7 / CM-6**: Windows Defender Firewall profile enforcement (Domain, Private, Public)
- **CM-7**: Least functionality checks for legacy SMBv1 and Remote Desktop (DenyTSConnections)
- **AC-2**: Built-in Guest account status verification
- **CM-6 / AC-6**: User Account Control (EnableLUA) enforcement

## Usage
1. Run .\collect_baseline.ps1 from an **elevated (Administrator)** PowerShell 7 session to export aseline_telemetry.json.
2. Run python .\audit_baseline.py to evaluate compliance and generate poam_baseline_findings.csv when findings are detected.

## Data Hygiene
Host telemetry (aseline_telemetry.json), compliance exports (poam_baseline_findings.csv), and general *.json / *.csv artifacts are excluded via .gitignore.
