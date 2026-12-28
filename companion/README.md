# iPhone Guardian — Companion Desktop Forensics CLI

Because iOS sandboxing prevents any standard App Store app from inspecting system crash logs, other apps' containers, or full installed-app inventories, this optional zero-dependency Python CLI scans local **unencrypted iPhone backups** and **`sysdiagnose` archives** on your Mac, Linux, or Windows computer.

## Usage

```bash
cd companion
python3 -m guardian_forensics.cli scan /path/to/unpacked_backup_or_sysdiagnose --output report.json
```

Custom IOC JSON format (`--iocs iocs.json`):

```json
{
  "domains": ["malicious.example", "stalkerware.example"],
  "processes": ["suspicious_daemon"]
}
```

## Running Tests

```bash
cd companion
python3 -m unittest discover -s tests -v
```
