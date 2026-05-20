#!/bin/bash
#
# macOS Endpoint Health Check
# Author:  Elliot Eldridge
# Purpose: Audit security posture, compliance, and system health on a macOS endpoint.
#          Designed to surface issues relevant to endpoint management and MDM administration.
#
# Usage:   ./system_check.sh [--log <file>]
#          --log <file>   Also write output to a plain-text log file

set -uo pipefail

# ── Output & logging ──────────────────────────────────────────────────────────

LOG_FILE=""

# Parse arguments
while [[ $# -gt 0 ]]; do
    case "$1" in
        --log)
            LOG_FILE="${2:-}"
            [[ -z "$LOG_FILE" ]] && { echo "Error: --log requires a file path"; exit 1; }
            shift 2
            ;;
        --help|-h)
            grep '^#' "$0" | grep -v '#!/' | sed 's/^# \{0,1\}//'
            exit 0
            ;;
        *)
            echo "Unknown option: $1  (use --help for usage)"
            exit 1
            ;;
    esac
done

# tee to log file if requested (strip ANSI codes in the file)
if [[ -n "$LOG_FILE" ]]; then
    exec > >(tee >(sed 's/\x1B\[[0-9;]*[mK]//g' >> "$LOG_FILE")) 2>&1
fi

# ── Colors ────────────────────────────────────────────────────────────────────

if [[ -t 1 ]]; then          # only emit color codes when stdout is a terminal
    RED='\033[0;31m'
    GREEN='\033[0;32m'
    YELLOW='\033[1;33m'
    BLUE='\033[0;34m'
    CYAN='\033[0;36m'
    BOLD='\033[1m'
    RESET='\033[0m'
else
    RED='' GREEN='' YELLOW='' BLUE='' CYAN='' BOLD='' RESET=''
fi

# ── Pass/warn/fail counters ───────────────────────────────────────────────────

PASS_COUNT=0
FAIL_COUNT=0
WARN_COUNT=0

pass() { echo -e "  ${GREEN}[PASS]${RESET} $*"; PASS_COUNT=$((PASS_COUNT + 1)); }
fail() { echo -e "  ${RED}[FAIL]${RESET} $*"; FAIL_COUNT=$((FAIL_COUNT + 1)); }
warn() { echo -e "  ${YELLOW}[WARN]${RESET} $*"; WARN_COUNT=$((WARN_COUNT + 1)); }
info() { echo -e "  ${CYAN}[INFO]${RESET} $*"; }

section() {
    echo ""
    echo -e "${BOLD}${BLUE}  ── $1 $( printf '─%.0s' $(seq 1 $((46 - ${#1}))) )${RESET}"
}

# ── Helper: require root for certain checks ───────────────────────────────────

IS_ROOT=false
[[ "$(id -u)" -eq 0 ]] && IS_ROOT=true

need_root() {
    if [[ "$IS_ROOT" == false ]]; then
        warn "$1 — requires sudo (re-run with sudo for full results)"
        return 1
    fi
    return 0
}

# ══════════════════════════════════════════════════════════════════════════════
#  CHECK FUNCTIONS
# ══════════════════════════════════════════════════════════════════════════════

check_system_overview() {
    section "System Overview"

    local hostname model serial chip os_name os_version os_build uptime_str
    hostname=$(scutil --get ComputerName 2>/dev/null || hostname)
    os_name=$(sw_vers -productName)
    os_version=$(sw_vers -productVersion)
    os_build=$(sw_vers -buildVersion)
    model=$(system_profiler SPHardwareDataType 2>/dev/null | awk -F': ' '/Model Name/ {gsub(/^ +/,"",$2); print $2}')
    serial=$(system_profiler SPHardwareDataType 2>/dev/null | awk '/Serial Number/ {print $NF}')
    chip=$(sysctl -n machdep.cpu.brand_string 2>/dev/null || system_profiler SPHardwareDataType 2>/dev/null | awk -F': ' '/Chip/ {gsub(/^ +/,"",$2); print $2}')
    uptime_str=$(uptime | sed 's/.*up //' | sed 's/,  [0-9]* user.*//')

    info "Hostname : $hostname"
    info "Model    : $model"
    info "Serial   : $serial"
    info "Chip     : $chip"
    info "OS       : $os_name $os_version ($os_build)"
    info "Uptime   : $uptime_str"
    info "Run as   : $(id -un) ($(if $IS_ROOT; then echo root; else echo non-root; fi))"
}

# ── Security checks ───────────────────────────────────────────────────────────

check_filevault() {
    section "Disk Encryption (FileVault)"
    local status
    status=$(fdesetup status 2>&1)
    if echo "$status" | grep -qi "On"; then
        pass "FileVault is enabled — disk is encrypted at rest"
    else
        fail "FileVault is DISABLED — data is exposed if the device is lost or stolen"
    fi
}

check_sip() {
    section "System Integrity Protection (SIP)"
    local status
    status=$(csrutil status 2>&1)
    if echo "$status" | grep -qi "enabled"; then
        pass "SIP is enabled"
    else
        fail "SIP is DISABLED — kernel and system files are unprotected"
    fi
}

check_gatekeeper() {
    section "Gatekeeper"
    local status
    status=$(spctl --status 2>&1)
    if echo "$status" | grep -qi "enabled"; then
        pass "Gatekeeper is enabled — unsigned apps are blocked"
    else
        fail "Gatekeeper is DISABLED — unsigned and unnotarized apps can run freely"
    fi
}

check_firewall() {
    section "Application Firewall"
    # socketfilterfw is authoritative on macOS Ventura+; plist fallback for older versions
    local fw_output fw_state
    fw_output=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate 2>/dev/null || echo "")

    if [[ -n "$fw_output" ]]; then
        if echo "$fw_output" | grep -qi "enabled"; then
            pass "Firewall is ON — $fw_output"
        else
            fail "Firewall is OFF — $fw_output"
        fi
    else
        fw_state=$(defaults read /Library/Preferences/com.apple.alf globalstate 2>/dev/null || echo "unknown")
        case "$fw_state" in
            0) fail "Firewall is OFF" ;;
            1) pass "Firewall is ON (block unauthorized incoming connections)" ;;
            2) pass "Firewall is ON — block all connections mode" ;;
            *) warn "Could not determine firewall state" ;;
        esac
    fi

    local stealth
    stealth=$(/usr/libexec/ApplicationFirewall/socketfilterfw --getstealthmode 2>/dev/null || \
              defaults read /Library/Preferences/com.apple.alf stealthenabled 2>/dev/null || echo "0")
    if echo "$stealth" | grep -qi "enabled\|^1$"; then
        pass "Stealth mode is enabled (host ignores ICMP probes)"
    else
        warn "Stealth mode is disabled — device responds to network probes"
    fi
}

check_sip_and_secure_boot() {
    section "Secure Boot & Startup Security"
    if need_root "Startup Security details"; then
        local raw security_mode sip_status kext_status boot_args
        raw=$(bputil -d 2>/dev/null || echo "")

        # Extract only the fields we care about; bputil -d is very verbose
        security_mode=$(echo "$raw" | awk '/Security Mode:/ {print $3}')
        sip_status=$(echo "$raw"    | awk '/SIP Status:/ {print $3}')
        kext_status=$(echo "$raw"   | awk '/3rd Party Kexts Status:/ {print $4}')
        boot_args=$(echo "$raw"     | awk '/Boot Args Filtering Status:/ {print $4}')

        case "${security_mode,,}" in
            full)
                pass "Startup Security: Full Security" ;;
            reduced)
                warn "Startup Security: Reduced Security — some boot protections lowered" ;;
            permissive)
                fail "Startup Security: Permissive — boot-level protections are off" ;;
            *)
                warn "Startup Security: could not parse mode (raw: '$security_mode')" ;;
        esac

        [[ -n "$sip_status"   ]] && info "SIP (bputil):              $sip_status"
        [[ -n "$kext_status"  ]] && info "3rd-party kext loading:    $kext_status"
        [[ -n "$boot_args"    ]] && info "Boot-arg filtering:        $boot_args"
    fi
}

# ── Compliance checks ─────────────────────────────────────────────────────────

check_screensaver_lock() {
    section "Screensaver & Screen Lock Policy"

    local idle_time
    idle_time=$(defaults -currentHost read com.apple.screensaver idleTime 2>/dev/null \
        || defaults read com.apple.screensaver idleTime 2>/dev/null \
        || echo "")
    if [[ -z "$idle_time" ]]; then
        fail "Screensaver idle time is unset — treated as Never (unattended sessions are never locked)"
    elif [[ "$idle_time" -eq 0 ]]; then
        fail "Screensaver is set to Never — unattended sessions are never locked"
    elif [[ "$idle_time" -le 300 ]]; then
        pass "Screensaver activates after ${idle_time}s (within 5-minute policy)"
    else
        warn "Screensaver activates after ${idle_time}s — exceeds common 5-minute threshold"
    fi

    local require_pw
    require_pw=$(defaults read com.apple.screensaver askForPassword 2>/dev/null || echo "0")
    if [[ "$require_pw" == "1" ]]; then
        local delay
        delay=$(defaults read com.apple.screensaver askForPasswordDelay 2>/dev/null || echo "unknown")
        pass "Password required after screensaver (delay: ${delay}s)"
    else
        fail "Password NOT required after screensaver — unattended access risk"
    fi
}

check_admin_accounts() {
    section "Local Administrator Accounts"
    local admin_list
    admin_list=$(dscl . -read /Groups/admin GroupMembership 2>/dev/null | sed 's/GroupMembership: //')
    local count
    count=$(echo "$admin_list" | wc -w | tr -d ' ')

    if [[ "$count" -le 2 ]]; then
        pass "$count admin account(s) — acceptable: $admin_list"
    else
        warn "$count admin accounts found — review for least-privilege compliance"
        echo "         Admins: $admin_list"
    fi

    # Flag if guest account is active
    local guest
    guest=$(defaults read /Library/Preferences/com.apple.loginwindow GuestEnabled 2>/dev/null || echo "0")
    if [[ "$guest" == "1" ]]; then
        fail "Guest account is ENABLED — unauthorized users can log in"
    else
        pass "Guest account is disabled"
    fi
}

check_automatic_updates() {
    section "Automatic Software Updates"
    local auto_check auto_download auto_critical
    auto_check=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticCheckEnabled 2>/dev/null || echo "0")
    auto_download=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate AutomaticDownload 2>/dev/null || echo "0")
    auto_critical=$(defaults read /Library/Preferences/com.apple.SoftwareUpdate CriticalUpdateInstall 2>/dev/null || echo "0")

    [[ "$auto_check" == "1" ]]    && pass "Automatic update checks: enabled"    || warn "Automatic update checks: disabled"
    [[ "$auto_download" == "1" ]] && pass "Automatic downloads: enabled"        || warn "Automatic downloads: disabled"
    [[ "$auto_critical" == "1" ]] && pass "Critical security updates: auto-install enabled" || fail "Critical security updates: NOT auto-installed"
}

check_pending_updates() {
    section "Pending Software Updates"
    info "Querying softwareupdate — this may take a moment..."
    local updates
    updates=$(softwareupdate -l 2>&1)
    if echo "$updates" | grep -q "No new software available"; then
        pass "No pending software updates"
    else
        local count
        count=$(echo "$updates" | grep -c "^\*" || true)
        warn "$count update(s) pending"
        echo "$updates" | grep "^\*" | while IFS= read -r line; do
            echo "         $line"
        done
    fi
}

# ── Management checks ─────────────────────────────────────────────────────────

check_mdm_enrollment() {
    section "MDM Enrollment"
    local output
    output=$(profiles status -type enrollment 2>&1)
    if echo "$output" | grep -qi "Enrolled: Yes"; then
        pass "Device is MDM enrolled"
        echo "$output" | grep -i "MDM\|enrolled\|server" | while IFS= read -r line; do
            echo "         $line"
        done
    elif echo "$output" | grep -qi "Enrolled: No"; then
        warn "Device is NOT enrolled in MDM — no remote management or policy enforcement"
    else
        info "MDM enrollment status: $output"
    fi
}

check_config_profiles() {
    section "Configuration Profiles"
    local count
    count=$(profiles list 2>/dev/null | grep -c "attribute:" || true)
    if [[ "$count" -gt 0 ]]; then
        info "$count configuration profile(s) installed:"
        profiles list 2>/dev/null | grep "attribute:" | sed 's/attribute:/       •/'
    else
        info "No user-level configuration profiles installed"
    fi
}

# ── Attack surface ────────────────────────────────────────────────────────────

check_sharing_services() {
    section "Remote Access & Sharing Services"

    # Remote Login (SSH)
    if systemsetup -getremotelogin 2>/dev/null | grep -qi "Remote Login: On"; then
        warn "Remote Login (SSH) is ENABLED — verify this is intentional"
    else
        pass "Remote Login (SSH) is disabled"
    fi

    # Screen Sharing
    if launchctl list 2>/dev/null | grep -q "com.apple.screensharing"; then
        warn "Screen Sharing is ENABLED"
    else
        pass "Screen Sharing is disabled"
    fi

    # Remote Management (Apple Remote Desktop)
    if launchctl list 2>/dev/null | grep -q "com.apple.RemoteDesktop.agent\|com.apple.screensharing.agent"; then
        warn "Remote Management (ARD) appears ACTIVE"
    else
        pass "Remote Management (ARD) is disabled"
    fi

    # Printer Sharing
    if cupsctl 2>/dev/null | grep -q "_share_printers=1"; then
        warn "Printer Sharing is ENABLED"
    else
        pass "Printer Sharing is disabled"
    fi
}

check_bluetooth() {
    section "Bluetooth"
    # ControllerPowerState lives under the per-device key; use system_profiler as primary source
    local bt_status
    bt_status=$(system_profiler SPBluetoothDataType 2>/dev/null | awk -F': ' '/State:/ {gsub(/^ +/,"",$2); print $2; exit}')

    # Fall back to the preference plist
    if [[ -z "$bt_status" ]]; then
        local pwr
        pwr=$(defaults read /Library/Preferences/com.apple.Bluetooth ControllerPowerState 2>/dev/null || echo "")
        [[ "$pwr" == "1" ]] && bt_status="On"
        [[ "$pwr" == "0" ]] && bt_status="Off"
    fi

    case "$bt_status" in
        On|on)   warn "Bluetooth is ON — confirm no unauthorized device pairings" ;;
        Off|off) pass "Bluetooth is OFF" ;;
        *)       info "Bluetooth state could not be determined (try sudo)" ;;
    esac
}

# ── System health ─────────────────────────────────────────────────────────────

check_disk_health() {
    section "Storage & Disk Health"

    # Usage
    local used_pct total used avail
    read -r used_pct total used avail < <(df -H / | awk 'NR==2 {gsub("%",""); print $5, $2, $3, $4}')
    info "Volume /: $used used of $total ($avail available) — ${used_pct}% full"

    if [[ "$used_pct" -ge 90 ]]; then
        fail "Disk is ${used_pct}% full — critically low space"
    elif [[ "$used_pct" -ge 75 ]]; then
        warn "Disk is ${used_pct}% full — consider cleanup"
    else
        pass "Disk usage is healthy (${used_pct}% full)"
    fi

    # SMART status
    local smart
    smart=$(diskutil info disk0 2>/dev/null | awk -F': ' '/SMART Status/ {gsub(/^ +/,"",$2); print $2}')
    case "$smart" in
        Verified) pass "SMART status: Verified" ;;
        "")       info "SMART status: not available (may be external or VM)" ;;
        *)        fail "SMART status: $smart — disk may be failing" ;;
    esac
}

check_memory() {
    section "Memory"
    local total_bytes total_gb
    total_bytes=$(sysctl -n hw.memsize)
    total_gb=$(awk "BEGIN {printf \"%.0f\", $total_bytes / 1073741824}")

    local pagesize pages_free pages_inactive
    pagesize=$(vm_stat | awk '/page size/ {print $8}')
    pages_free=$(vm_stat | awk '/Pages free/ {gsub(/\./,""); print $3}')
    pages_inactive=$(vm_stat | awk '/Pages inactive/ {gsub(/\./,""); print $3}')
    local free_gb
    free_gb=$(awk "BEGIN {printf \"%.1f\", ($pages_free + $pages_inactive) * $pagesize / 1073741824}")

    local swap
    swap=$(sysctl -n vm.swapusage 2>/dev/null | awk '{print $6}' | tr -d 'M')
    info "Total RAM  : ${total_gb} GB"
    info "Avail RAM  : ~${free_gb} GB (free + reclaimable inactive)"
    if awk "BEGIN {exit ($swap > 1024) ? 0 : 1}"; then
        warn "Swap in use: ${swap}M — system may be under memory pressure"
    else
        info "Swap in use: ${swap}M"
    fi
}

check_network() {
    section "Network"

    # Show IP for each active interface using ifconfig
    local active_found=false
    while IFS= read -r line; do
        info "Interface: $line"
        active_found=true
    done < <(ifconfig 2>/dev/null | awk '
        /^[a-z]/ { iface = $1; gsub(/:/, "", iface) }
        /inet / && !/127\.0\.0\.1/ { print iface " → " $2 }
    ')
    $active_found || warn "No active network interfaces detected"

    # DNS servers
    local dns
    dns=$(scutil --dns 2>/dev/null | awk '/nameserver\[/ {print $3}' | sort -u | tr '\n' ' ')
    info "DNS servers: ${dns:-none found}"

    # Internet reachability
    if curl -sf --max-time 5 https://www.apple.com > /dev/null 2>&1; then
        pass "Internet reachability: OK"
    else
        fail "Internet reachability: FAILED — check network connectivity"
    fi
}

# ── Summary ───────────────────────────────────────────────────────────────────

print_summary() {
    echo ""
    echo -e "${BOLD}${BLUE}  ── Summary ──────────────────────────────────────${RESET}"
    echo ""
    echo -e "    ${GREEN}[PASS]${RESET}  $PASS_COUNT checks passed"
    echo -e "    ${YELLOW}[WARN]${RESET}  $WARN_COUNT warnings"
    echo -e "    ${RED}[FAIL]${RESET}  $FAIL_COUNT critical issues"
    echo ""

    if [[ "$FAIL_COUNT" -gt 0 ]]; then
        echo -e "  ${RED}${BOLD}Action required:${RESET} $FAIL_COUNT critical issue(s) need attention."
    elif [[ "$WARN_COUNT" -gt 0 ]]; then
        echo -e "  ${YELLOW}${BOLD}Review recommended:${RESET} $WARN_COUNT warning(s) found — no critical failures."
    else
        echo -e "  ${GREEN}${BOLD}All checks passed — endpoint looks healthy.${RESET}"
    fi

    [[ -n "$LOG_FILE" ]] && echo "" && info "Report saved to: $LOG_FILE"
    echo ""
}

# ══════════════════════════════════════════════════════════════════════════════
#  MAIN
# ══════════════════════════════════════════════════════════════════════════════

echo ""
echo -e "${BOLD}╔════════════════════════════════════════════════╗${RESET}"
echo -e "${BOLD}║        macOS Endpoint Health Check             ║${RESET}"
echo -e "${BOLD}║        Author: Elliot Eldridge                 ║${RESET}"
printf "${BOLD}║        %-38s ║${RESET}\n" "$(date '+%Y-%m-%d %H:%M:%S')"
echo -e "${BOLD}╚════════════════════════════════════════════════╝${RESET}"

check_system_overview
check_filevault
check_sip
check_gatekeeper
check_firewall
check_sip_and_secure_boot
check_screensaver_lock
check_admin_accounts
check_automatic_updates
check_pending_updates
check_mdm_enrollment
check_config_profiles
check_sharing_services
check_bluetooth
check_disk_health
check_memory
check_network

print_summary

# Exit with non-zero if any critical failures were found (useful for CI/MDM integrations)
[[ "$FAIL_COUNT" -eq 0 ]] && exit 0 || exit 1
