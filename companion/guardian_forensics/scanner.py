"""Core IOC scanning engine for unpacked iPhone backups and sysdiagnose directories."""

from __future__ import annotations

import json
import plistlib
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Iterable, Sequence

DEFAULT_DOMAIN_IOCS: tuple[str, ...] = (
    "c2-dropper.invalid",
    "stalkerware-sync.invalid",
    "spyware-beacon.invalid",
)

DEFAULT_PROCESS_IOCS: tuple[str, ...] = (
    "bh",
    "roleaccountd",
    "pcsd_spyware_test",
)

TEXT_EXTENSIONS: frozenset[str] = frozenset(
    {".log", ".txt", ".ips", ".crash", ".json", ".csv", ".xml", ".mobileconfig"}
)


@dataclass(frozen=True)
class ForensicFinding:
    category: str
    severity: str
    title: str
    artifact_path: str
    evidence: str


@dataclass
class ScanReport:
    target_path: str
    files_scanned: int = 0
    installed_apps_detected: list[str] = field(default_factory=list)
    findings: list[ForensicFinding] = field(default_factory=list)

    def to_dict(self) -> dict:
        return {
            "target_path": self.target_path,
            "files_scanned": self.files_scanned,
            "installed_apps_detected": sorted(set(self.installed_apps_detected)),
            "finding_count": len(self.findings),
            "findings": [asdict(item) for item in self.findings],
        }


def load_iocs(ioc_file: Path | None) -> tuple[tuple[str, ...], tuple[str, ...]]:
    """Loads custom JSON IOC file if provided, otherwise returns defaults."""
    if ioc_file is None:
        return DEFAULT_DOMAIN_IOCS, DEFAULT_PROCESS_IOCS
    payload = json.loads(ioc_file.read_text(encoding="utf-8"))
    domains = tuple(d.lower().strip() for d in payload.get("domains", []) if d.strip())
    processes = tuple(p.strip() for p in payload.get("processes", []) if p.strip())
    return domains or DEFAULT_DOMAIN_IOCS, processes or DEFAULT_PROCESS_IOCS


def scan_directory(
    target_dir: Path,
    domain_iocs: Sequence[str] = DEFAULT_DOMAIN_IOCS,
    process_iocs: Sequence[str] = DEFAULT_PROCESS_IOCS,
) -> ScanReport:
    """Scans an unpacked iPhone backup or sysdiagnose directory locally."""
    if not target_dir.exists() or not target_dir.is_dir():
        raise FileNotFoundError(f"Scan target does not exist or is not a directory: {target_dir}")

    report = ScanReport(target_path=str(target_dir.resolve()))
    lower_domains = [d.lower() for d in domain_iocs]
    lower_processes = [p.lower() for p in process_iocs]

    for path in _iter_files(target_dir):
        report.files_scanned += 1
        rel = str(path.relative_to(target_dir))

        # 1. Inspect mobileconfig profiles
        if path.suffix.lower() == ".mobileconfig":
            report.findings.append(
                ForensicFinding(
                    category="configuration_profile",
                    severity="high",
                    title="Configuration Profile Artifact Found",
                    artifact_path=rel,
                    evidence="Verify this profile is trusted and does not install rogue MDM/VPN/root certificates.",
                )
            )

        # 2. Extract installed app bundle IDs from backup Info.plist if present
        if path.name == "Info.plist":
            report.installed_apps_detected.extend(_extract_apps_from_info_plist(path))

        # 3. Scan text/log/crash artifacts for domain & process IOCs
        if path.suffix.lower() in TEXT_EXTENSIONS:
            _scan_text_file(path, rel, lower_domains, lower_processes, report)

    return report


def _iter_files(root: Path) -> Iterable[Path]:
    for item in sorted(root.rglob("*")):
        if item.is_file() and not item.is_symlink():
            yield item


def _extract_apps_from_info_plist(plist_path: Path) -> list[str]:
    try:
        with plist_path.open("rb") as fh:
            data = plistlib.load(fh)
        apps = data.get("Installed Applications")
        if isinstance(apps, list):
            return [str(app) for app in apps]
    except Exception:
        return []
    return []


def _scan_text_file(
    file_path: Path,
    rel_path: str,
    domain_iocs: Sequence[str],
    process_iocs: Sequence[str],
    report: ScanReport,
) -> None:
    try:
        content = file_path.read_text(encoding="utf-8", errors="ignore")
    except OSError:
        return

    lower_content = content.lower()
    for domain in domain_iocs:
        if domain in lower_content:
            report.findings.append(
                ForensicFinding(
                    category="network_ioc",
                    severity="critical",
                    title=f"Matched Suspicious Domain IOC: {domain}",
                    artifact_path=rel_path,
                    evidence=f"Found domain indicator '{domain}' in {rel_path}.",
                )
            )

    for proc in process_iocs:
        if proc in lower_content:
            report.findings.append(
                ForensicFinding(
                    category="process_ioc",
                    severity="high",
                    title=f"Matched Suspicious Process IOC: {proc}",
                    artifact_path=rel_path,
                    evidence=f"Found process indicator '{proc}' in {rel_path}.",
                )
            )
