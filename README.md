# macOS Endpoint Health Check

A Bash script that audits the security posture, compliance state, and system health of a macOS endpoint. Designed to surface issues relevant to endpoint management and MDM administration.

## Features

Checks are grouped into four categories:

**Security**
- FileVault (disk encryption)
- System Integrity Protection (SIP)
- Gatekeeper (app signing enforcement)
- Application Firewall state + stealth mode
- Secure Boot / Startup Security level (requires sudo)

**Compliance**
- Screensaver idle timeout and password-on-wake policy
- Local administrator account count and guest account status
- Automatic update settings (check, download, critical installs)
- Pending software updates

**Endpoint Management**
- MDM enrollment status (DEP and manual)
- Installed configuration profiles

**Attack Surface & Health**
- Remote access services (SSH, Screen Sharing, Remote Desktop, Printer Sharing)
- Bluetooth state
- Disk usage and SMART health
- Memory usage and swap pressure
- Active network interfaces, DNS servers, and internet reachability

Each check is rated **PASS**, **WARN**, or **FAIL**, and a summary count is printed at the end. The script exits with code `0` if no failures are found, or `1` if any critical issues are detected — useful for scripting or MDM integrations.

## Requirements

- macOS (tested on Sequoia 15.x, Apple Silicon)
- Bash 3.2+ (ships with macOS)
- Some checks require `sudo` for full results (firewall stealth mode, Secure Boot level)

## Usage

```bash
# Clone the repo
git clone https://github.com/eElliote/MacOS-System-Check.git
cd MacOS-System-Check

# Make executable (first run only)
chmod +x system_check.sh

# Run as current user
./system_check.sh

# Run with elevated privileges for full results
sudo ./system_check.sh

# Save a plain-text report (ANSI color codes are stripped automatically)
sudo ./system_check.sh --log report.txt
```

### Options

| Flag | Description |
|---|---|
| `--log <file>` | Write a color-stripped copy of the output to a file |
| `--help` | Print usage information |

## Sample Output

```
╔════════════════════════════════════════════════╗
║        macOS Endpoint Health Check             ║
║        Author: Elliot Eldridge                 ║
║        2026-05-20                              ║
╚════════════════════════════════════════════════╝

  ── System Overview ───────────────────────────────
  [INFO] Hostname : MacBook Air
  [INFO] OS       : macOS 15.6.1 (24G90)
  [INFO] Chip     : Apple M2

  ── Disk Encryption (FileVault) ───────────────────
  [FAIL] FileVault is DISABLED — data is exposed if the device is lost or stolen

  ── Application Firewall ──────────────────────────
  [PASS] Firewall is ON (block unauthorized incoming connections)
  [PASS] Stealth mode is enabled (host ignores ICMP probes)

  ...

  ── Summary ──────────────────────────────────────

    [PASS]  15 checks passed
    [WARN]   4 warnings
    [FAIL]   1 critical issues

  Action required: 1 critical issue(s) need attention.
```

## Remediation Reference

Common findings and how to resolve them:

| Finding | Remediation |
|---|---|
| FileVault disabled | System Settings → Privacy & Security → FileVault → Turn On |
| Firewall OFF | System Settings → Network → Firewall → Turn On |
| Screensaver not locking | System Settings → Lock Screen → set timeout and require password |
| Guest account enabled | System Settings → Users & Groups → Guest User → disable |
| Pending OS update | `sudo softwareupdate -ia` or System Settings → General → Software Update |
| SSH enabled unexpectedly | System Settings → General → Sharing → Remote Login → off |
| Not MDM enrolled | Enroll via your organization's MDM (Jamf, Mosyle, Kandji, etc.) |

## Notes

- The script reads system state only — it makes no changes to your machine.
- Color output is automatically disabled when piped or redirected (safe for log files and CI).
- Checks that require root gracefully degrade with a `[WARN]` message rather than failing hard.

## Author

Elliot Eldridge — [GitHub](https://github.com/eElliote)
