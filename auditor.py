"""Read-only macOS security posture checks for CyberShield.

This module reports configuration signals; it never changes macOS settings.
Some checks may be unavailable depending on macOS version or permissions.
"""

from __future__ import annotations

import platform
import re
import subprocess
from datetime import datetime, timezone
from typing import Any

COMMAND_TIMEOUT = 12


def run_command(command: list[str], timeout: int = COMMAND_TIMEOUT) -> tuple[int | None, str, str]:
    """Run a fixed read-only command without a shell. Never raises for normal OS errors."""
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
        return completed.returncode, completed.stdout.strip(), completed.stderr.strip()
    except subprocess.TimeoutExpired:
        return None, "", "Command timed out"
    except FileNotFoundError:
        return None, "", f"Command not found: {command[0]}"
    except PermissionError:
        return None, "", "Permission denied"
    except OSError as exc:
        return None, "", str(exc)


def make_check(
    check_id: str,
    title: str,
    category: str,
    status: str,
    summary: str,
    details: str,
    recommendation: str,
) -> dict[str, str]:
    return {
        "id": check_id,
        "title": title,
        "category": category,
        "status": status,
        "summary": summary,
        "details": details,
        "recommendation": recommendation,
    }


def check_filevault() -> dict[str, str]:
    code, stdout, stderr = run_command(["/usr/bin/fdesetup", "status"])
    text = f"{stdout}\n{stderr}".strip()
    lower = text.lower()
    if "filevault is on" in lower:
        status, summary = "pass", "FileVault is enabled"
        recommendation = "Keep FileVault enabled and store your recovery key securely."
    elif "filevault is off" in lower:
        status, summary = "warning", "FileVault is disabled"
        recommendation = "Review System Settings → Privacy & Security → FileVault. Enabling encryption may require your account password and a restart. Back up important data first."
    else:
        status, summary = "unknown", "Could not determine FileVault status"
        recommendation = "Open System Settings → Privacy & Security → FileVault and check its status manually."
    return make_check("filevault", "FileVault encryption", "Data protection", status, summary, text or f"Exit code: {code}", recommendation)


def check_firewall() -> dict[str, str]:
    command = ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getglobalstate"]
    code, stdout, stderr = run_command(command)
    text = f"{stdout}\n{stderr}".strip()
    lower = text.lower()
    if "firewall is enabled" in lower or "state = 1" in lower:
        status, summary = "pass", "macOS Application Firewall is enabled"
        recommendation = "Keep the firewall enabled. Review allowed applications periodically in Firewall Options."
    elif "firewall is disabled" in lower or "state = 0" in lower:
        status, summary = "warning", "macOS Application Firewall is disabled"
        recommendation = "Review System Settings → Network → Firewall and consider enabling it, especially on public networks."
    else:
        status, summary = "unknown", "Could not determine firewall status"
        recommendation = "Check System Settings → Network → Firewall manually."
    return make_check("firewall", "Application Firewall", "Network protection", status, summary, text or f"Exit code: {code}", recommendation)


def check_gatekeeper() -> dict[str, str]:
    code, stdout, stderr = run_command(["/usr/sbin/spctl", "--status"])
    text = f"{stdout}\n{stderr}".strip()
    lower = text.lower()
    if "assessments enabled" in lower:
        status, summary = "pass", "Gatekeeper assessments are enabled"
        recommendation = "Keep Gatekeeper enabled. It helps enforce macOS app security checks."
    elif "assessments disabled" in lower:
        status, summary = "warning", "Gatekeeper assessments are disabled"
        recommendation = "Review Gatekeeper in System Settings → Privacy & Security. Avoid bypassing app security checks for untrusted software."
    else:
        status, summary = "unknown", "Could not determine Gatekeeper status"
        recommendation = "Review System Settings → Privacy & Security manually."
    return make_check("gatekeeper", "Gatekeeper", "App protection", status, summary, text or f"Exit code: {code}", recommendation)


def check_sip() -> dict[str, str]:
    code, stdout, stderr = run_command(["/usr/bin/csrutil", "status"])
    text = f"{stdout}\n{stderr}".strip()
    lower = text.lower()
    if "system integrity protection status: enabled" in lower:
        status, summary = "pass", "System Integrity Protection is enabled"
        recommendation = "Keep SIP enabled. Changing it requires a deliberate Recovery-mode procedure and should not be done for routine troubleshooting."
    elif "system integrity protection status: disabled" in lower:
        status, summary = "warning", "System Integrity Protection is disabled"
        recommendation = "Review why SIP is disabled. Re-enabling it normally requires macOS Recovery; follow Apple's guidance before making changes."
    else:
        status, summary = "unknown", "Could not determine SIP status"
        recommendation = "Check SIP status in Terminal with `csrutil status`. Some managed or recovery environments may limit the result."
    return make_check("sip", "System Integrity Protection", "System protection", status, summary, text or f"Exit code: {code}", recommendation)


def check_update_schedule() -> dict[str, str]:
    code, stdout, stderr = run_command(["/usr/sbin/softwareupdate", "--schedule"])
    text = f"{stdout}\n{stderr}".strip()
    lower = text.lower()
    if "automatic check is on" in lower or "automatic check is enabled" in lower:
        status, summary = "pass", "Automatic update checks are enabled"
        recommendation = "Also review System Settings → General → Software Update → Automatic Updates. This check reports the schedule only; it does not verify every automatic installation option."
    elif "automatic check is off" in lower or "automatic check is disabled" in lower:
        status, summary = "warning", "Automatic update checks are disabled"
        recommendation = "Review System Settings → General → Software Update → Automatic Updates and enable appropriate update checks and security responses."
    else:
        status, summary = "unknown", "Could not determine automatic update-check status"
        recommendation = "Review System Settings → General → Software Update → Automatic Updates manually."
    return make_check("updates", "Automatic update checks", "Patch management", status, summary, text or f"Exit code: {code}", recommendation)


def check_stealth_mode() -> dict[str, str]:
    command = ["/usr/libexec/ApplicationFirewall/socketfilterfw", "--getstealthmode"]
    code, stdout, stderr = run_command(command)
    text = f"{stdout}\n{stderr}".strip()
    lower = text.lower()
    if "stealth mode enabled" in lower or "stealth mode is on" in lower:
        status, summary = "pass", "Firewall stealth mode is enabled"
        recommendation = "Keep this setting enabled if it fits your network needs. It reduces responses to certain unsolicited network probes."
    elif "stealth mode disabled" in lower or "stealth mode is off" in lower:
        status, summary = "info", "Firewall stealth mode is disabled"
        recommendation = "Consider enabling stealth mode in Firewall Options, particularly when using untrusted networks. This is an optional defense-in-depth setting."
    else:
        status, summary = "unknown", "Could not determine stealth-mode status"
        recommendation = "Check Firewall Options in System Settings → Network → Firewall."
    return make_check("stealth", "Firewall stealth mode", "Network protection", status, summary, text or f"Exit code: {code}", recommendation)


def check_time_machine() -> dict[str, str]:
    code, stdout, stderr = run_command(["/usr/bin/tmutil", "destinationinfo"])
    text = f"{stdout}\n{stderr}".strip()
    lower = text.lower()
    if "no destinations configured" in lower or not text:
        status, summary = "info", "No Time Machine destination was detected"
        recommendation = "Consider configuring regular backups. Backups help recovery after device loss, malware, or accidental deletion."
    elif "destination id" in lower or "name" in lower:
        status, summary = "info", "A Time Machine destination appears to be configured"
        recommendation = "Verify that backups are completing successfully and that the backup disk is protected. This check does not verify the latest backup contents."
    else:
        status, summary = "unknown", "Could not determine Time Machine configuration"
        recommendation = "Open System Settings → General → Time Machine and review your backup configuration."
    return make_check("backup", "Time Machine backup configuration", "Recovery", status, summary, text or f"Exit code: {code}", recommendation)


def system_information() -> dict[str, str]:
    version_code, version_out, _ = run_command(["/usr/bin/sw_vers", "-productVersion"])
    build_code, build_out, _ = run_command(["/usr/bin/sw_vers", "-buildVersion"])
    model_code, model_out, _ = run_command(["/usr/sbin/sysctl", "-n", "hw.model"])
    return {
        "computer_name": platform.node() or "Mac",
        "macos_version": version_out or "Unavailable",
        "build_version": build_out or "Unavailable",
        "model": model_out or "Unavailable",
        "architecture": platform.machine() or "Unavailable",
        "checked_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
    }


def run_audit() -> dict[str, Any]:
    """Run all read-only checks and return a JSON-serializable report."""
    if platform.system() != "Darwin":
        raise RuntimeError("Mac Security Auditor is designed to run on macOS.")

    checks = [
        check_filevault(),
        check_firewall(),
        check_gatekeeper(),
        check_sip(),
        check_update_schedule(),
        check_stealth_mode(),
        check_time_machine(),
    ]

    counts = {
        "pass": sum(item["status"] == "pass" for item in checks),
        "warning": sum(item["status"] == "warning" for item in checks),
        "info": sum(item["status"] == "info" for item in checks),
        "unknown": sum(item["status"] == "unknown" for item in checks),
    }
    scored = counts["pass"] + counts["warning"]
    score = round((counts["pass"] / scored) * 100) if scored else None

    return {
        "product": "CyberShield Mac Security Auditor",
        "generated_at": datetime.now(timezone.utc).astimezone().isoformat(timespec="seconds"),
        "system": system_information(),
        "score": score,
        "counts": counts,
        "checks": checks,
        "notice": (
            "Read-only baseline checks, not a complete security assessment. "
            "Unknown means the check could not be verified; it is not treated as a pass or failure. "
            "The score is a simple ratio of passed to warning checks and is not a security rating or guarantee."
        ),
    }
