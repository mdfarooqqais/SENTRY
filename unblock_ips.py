"""
SENTRY Firewall Cleanup Utility
Lists or removes Windows Defender Firewall rules created by SENTRY (SENTRY_BLOCK_*).
Run in an Administrator terminal on the defender laptop between/after live demos.
"""
import argparse
import ctypes
import sys

from capture.firewall import (
    clear_all_blocks,
    list_sentry_block_rules,
    unblock_ip,
)


def is_admin():
    """Return True if running with Administrator privileges on Windows."""
    try:
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def main():
    parser = argparse.ArgumentParser(
        description="List or remove SENTRY Windows Firewall block rules."
    )
    parser.add_argument(
        "--ip",
        help="Unblock a specific IP address instead of clearing all SENTRY rules.",
    )
    parser.add_argument(
        "--list",
        action="store_true",
        help="List active SENTRY firewall rules without deleting them.",
    )
    args = parser.parse_args()

    rules = list_sentry_block_rules()
    if args.list:
        if not rules:
            print("No active SENTRY firewall block rules found.")
        else:
            print(f"Active SENTRY firewall rules ({len(rules)}):")
            for r in rules:
                print(f"  - {r}")
        return 0

    if not is_admin():
        print("[!] Please run this script from an Administrator PowerShell/CMD terminal.")
        return 1

    if args.ip:
        if unblock_ip(args.ip):
            print(f"[+] Removed SENTRY firewall block rules for IP: {args.ip}")
            return 0
        print(f"[-] No SENTRY firewall rules found for IP: {args.ip}")
        return 0

    if not rules:
        print("No active SENTRY firewall block rules found.")
        return 0

    removed, failed = clear_all_blocks()
    for r in removed:
        print(f"[+] Removed rule: {r}")
    for r in failed:
        print(f"[!] Failed to remove rule: {r}")

    print(f"\nDone. Removed {len(removed)} rule(s), {len(failed)} failure(s).")
    return 0 if not failed else 1


if __name__ == "__main__":
    sys.exit(main())
