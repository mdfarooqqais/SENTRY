import re
import subprocess

# Keep track of blocked IPs to avoid redundant firewall rules
blocked_ips = set()

RULE_PREFIX_IN = "SENTRY_BLOCK_IN_"
RULE_PREFIX_OUT = "SENTRY_BLOCK_OUT_"


def block_ip(ip_address, reason="Suspicious Activity"):
    """
    Blocks an IP address using Windows Defender Firewall.
    Must be run as Administrator.
    """
    # Don't block local loopback or already blocked IPs
    if ip_address in blocked_ips or ip_address in ["127.0.0.1", "localhost", "0.0.0.0"]:
        return False

    try:
        rule_name_in = f"{RULE_PREFIX_IN}{ip_address}"
        rule_name_out = f"{RULE_PREFIX_OUT}{ip_address}"

        # Block incoming traffic
        cmd_in = f'netsh advfirewall firewall add rule name="{rule_name_in}" dir=in action=block remoteip={ip_address}'
        subprocess.run(cmd_in, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        # Block outgoing traffic
        cmd_out = f'netsh advfirewall firewall add rule name="{rule_name_out}" dir=out action=block remoteip={ip_address}'
        subprocess.run(cmd_out, shell=True, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

        blocked_ips.add(ip_address)
        print(f"\n[\u2718] ACTIVE MITIGATION: Windows Firewall rule added! BLOCKED IP {ip_address} (Reason: {reason})")
        return True

    except subprocess.CalledProcessError:
        print(f"\n[!] MITIGATION FAILED: Could not block {ip_address}. Are you running the terminal as Administrator?")
        return False


def list_sentry_block_rules():
    """
    Returns sorted unique SENTRY firewall rule names currently present in Windows Firewall.
    """
    result = subprocess.run(
        ["netsh", "advfirewall", "firewall", "show", "rule", "name=all"],
        capture_output=True,
        text=True,
        check=False,
    )
    output = (result.stdout or "") + "\n" + (result.stderr or "")
    rules = re.findall(r"(SENTRY_BLOCK_(?:IN|OUT)_[^\s\r\n]+)", output)
    return sorted(set(rules))


def unblock_ip(ip_address):
    """
    Removes SENTRY Windows Firewall block rules for a specific IP address.
    Must be run as Administrator.
    """
    removed = 0
    for prefix in (RULE_PREFIX_IN, RULE_PREFIX_OUT):
        rule_name = f"{prefix}{ip_address}"
        res = subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            removed += 1

    blocked_ips.discard(ip_address)
    return removed > 0


def clear_all_blocks():
    """
    Removes all SENTRY_BLOCK_IN_* and SENTRY_BLOCK_OUT_* rules from Windows Firewall.
    Returns a tuple: (removed_rules_list, failed_rules_list).
    """
    rules = list_sentry_block_rules()
    removed = []
    failed = []

    for rule_name in rules:
        res = subprocess.run(
            ["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule_name}"],
            capture_output=True,
            text=True,
            check=False,
        )
        if res.returncode == 0:
            removed.append(rule_name)
        else:
            failed.append(rule_name)

    if not failed:
        blocked_ips.clear()

    return removed, failed

