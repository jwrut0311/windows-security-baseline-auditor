import csv
import json
from datetime import datetime, timezone
from pathlib import Path

TELEMETRY_FILE = Path("baseline_telemetry.json")
POAM_OUTPUT_FILE = Path("poam_baseline_findings.csv")


def evaluate_baseline(data: dict) -> list[dict]:
    findings = []
    host = data.get("Hostname", "UNKNOWN")
    audit_date = datetime.now(timezone.utc).strftime("%Y-%m-%d")

    for profile in data.get("FirewallProfiles", []):
        name = profile.get("Name", "Unknown")
        enabled = bool(profile.get("Enabled", False))
        if not enabled:
            findings.append({
                "POAM_ID": f"CM6-FW-{name.upper()}",
                "Host": host,
                "Control_ID": "SC-7 / CM-6",
                "Check_Name": f"Windows Defender Firewall ({name} Profile)",
                "Expected_State": "Enabled (True)",
                "Actual_State": str(enabled),
                "Severity": "High",
                "Remediation": f"Enable Windows Defender Firewall for the {name} profile via Set-NetFirewallProfile -Profile {name} -Enabled True.",
                "Date_Identified": audit_date,
            })

    smb1 = str(data.get("SMBv1State", "Unknown"))
    if smb1.lower() != "disabled":
        findings.append({
            "POAM_ID": "CM7-SMBV1-001",
            "Host": host,
            "Control_ID": "CM-7",
            "Check_Name": "SMBv1 Legacy Protocol Disabled",
            "Expected_State": "Disabled",
            "Actual_State": smb1,
            "Severity": "High",
            "Remediation": "Disable SMBv1 via Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol.",
            "Date_Identified": audit_date,
        })

    guest_enabled = bool(data.get("GuestEnabled", False))
    if guest_enabled:
        findings.append({
            "POAM_ID": "AC2-GUEST-001",
            "Host": host,
            "Control_ID": "AC-2",
            "Check_Name": "Built-in Guest Account Disabled",
            "Expected_State": "False",
            "Actual_State": str(guest_enabled),
            "Severity": "Moderate",
            "Remediation": "Disable the local Guest account via Disable-LocalUser -Name 'Guest'.",
            "Date_Identified": audit_date,
        })

    uac = data.get("UACEnableLUA", 0)
    if uac != 1:
        findings.append({
            "POAM_ID": "CM6-UAC-001",
            "Host": host,
            "Control_ID": "CM-6 / AC-6",
            "Check_Name": "User Account Control (EnableLUA)",
            "Expected_State": "1 (Enabled)",
            "Actual_State": str(uac),
            "Severity": "High",
            "Remediation": "Set EnableLUA DWORD to 1 under HKLM:\\SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System.",
            "Date_Identified": audit_date,
        })

    rdp_deny = data.get("RDPDeny", 0)
    if rdp_deny != 1:
        findings.append({
            "POAM_ID": "CM7-RDP-001",
            "Host": host,
            "Control_ID": "CM-7 / AC-17",
            "Check_Name": "Remote Desktop Services Disabled",
            "Expected_State": "1 (Disabled)",
            "Actual_State": str(rdp_deny),
            "Severity": "Moderate",
            "Remediation": "Disable RDP if not operationally required via Set-ItemProperty fDenyTSConnections = 1.",
            "Date_Identified": audit_date,
        })

    return findings


def main() -> None:
    if not TELEMETRY_FILE.exists():
        print("[!] baseline_telemetry.json not found. Run .\\collect_baseline.ps1 first.")
        return

    with TELEMETRY_FILE.open("r", encoding="utf-8-sig") as f:
        telemetry = json.load(f)

    findings = evaluate_baseline(telemetry)

    print(f"=== NIST SP 800-53 Security Baseline Audit: {telemetry.get('Hostname')} ===")
    if not findings:
        print("[PASS] All 5 baseline checks passed. Zero POA&M findings generated.")
        return

    print(f"[FAIL] {len(findings)} non-compliant control(s) detected:")
    for item in findings:
        print(f"  - [{item['Severity']}] {item['Control_ID']} | {item['Check_Name']} (Actual: {item['Actual_State']})")

    fieldnames = [
        "POAM_ID",
        "Host",
        "Control_ID",
        "Check_Name",
        "Expected_State",
        "Actual_State",
        "Severity",
        "Remediation",
        "Date_Identified",
    ]
    with POAM_OUTPUT_FILE.open("w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(findings)

    print(f"[+] POA&M findings exported to {POAM_OUTPUT_FILE}")


if __name__ == "__main__":
    main()
