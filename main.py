# main.py — Framework entry point and menu launcher.
#
# This script is the only file the user needs to run directly.
# It presents a simple menu and delegates all real work to two sub-tools,
# each launched in its own subprocess:
#
#   evil_twin.py  — Attack mode: scan, clone the target AP, deauth the victim,
#                   serve a captive portal, and capture credentials.
#   defense_tool.py — Defense mode: passive learning + active Evil Twin detection
#                     and prevention (WIPS).
#
# Why subprocess instead of importing and calling functions directly?
#   Each tool stops NetworkManager, sets interfaces into monitor mode, and runs
#   long-lived daemons (hostapd, dnsmasq, Flask).  Isolating them in a child
#   process means their setup/teardown cannot corrupt this process's state, and
#   a Ctrl+C inside the tool stays contained — it does not kill the menu.

import os
import subprocess
import time
import sys


# ---------------------------------------------------------------------------
# UI helpers
# ---------------------------------------------------------------------------

def print_banner():
    """Clear the terminal and print the framework header.

    os.system('clear') is used intentionally — print('\033[2J') would scroll
    the terminal buffer rather than truly clearing it on some emulators.
    """
    os.system('clear')
    print("\033[94m" + "="*55)
    print("      Nadav Cohen and Sariel Moshe")
    print("      Assignment 1: Evil Twin & WIPS Framework")
    print("="*55 + "\033[0m\n")

def _prompt_enter():
    """Block until the user presses Enter, then return to the menu loop.

    The KeyboardInterrupt handler silently swallows Ctrl+C here so the user
    can escape a hung child process and land back at this prompt without
    propagating the signal up and killing the menu entirely.
    """
    try:
        input("\n[i] Press Enter to return to the main menu...")
    except KeyboardInterrupt:
        pass


# ---------------------------------------------------------------------------
# Module launchers
# ---------------------------------------------------------------------------

def run_attack():
    """Launch the Evil Twin attack tool as a child process and wait for it.

    subprocess.run() blocks until evil_twin.py exits (or the user kills it
    with Ctrl+C).  The child handles all its own cleanup (killall dnsmasq /
    hostapd, restore NetworkManager) before it exits, so we only need to
    catch the two signals that can reach the parent:

      KeyboardInterrupt — Ctrl+C is delivered to the whole process group;
        the child already printed its shutdown message, so we just return.
      Exception — catches unexpected failures (e.g. the file is missing)
        without crashing the menu loop.
    """
    print("\033[91m[*] Initializing Evil Twin Attack Module...\033[0m")
    try:
        subprocess.run(["sudo", "python3", "evil_twin.py"])
    except KeyboardInterrupt:
        pass  # child already received Ctrl+C and handled its own cleanup
    except Exception as e:
        print(f"\n[!] An error occurred: {e}")
    _prompt_enter()

def run_defense():
    """Launch the WIPS defense tool as a child process and wait for it.

    Mirrors run_attack() — same subprocess isolation rationale applies.
    defense_tool.py sets the interface into monitor mode, so when it exits
    (normally or via Ctrl+C) it is responsible for restoring managed mode.
    """
    print("\033[92m[*] Initializing Wireless Intrusion Prevention System...\033[0m")
    try:
        subprocess.run(["sudo", "python3", "defense_tool.py"])
    except KeyboardInterrupt:
        pass
    except Exception as e:
        print(f"\n[!] An error occurred: {e}")
    _prompt_enter()


# ---------------------------------------------------------------------------
# Main menu loop
# ---------------------------------------------------------------------------

def main():
    """Display the menu in a loop until the user chooses to exit.

    On exit (choice 3 or Ctrl+C) we issue a best-effort killall for dnsmasq
    and hostapd.  This is a safety net for the case where the child process
    was killed abruptly and did not run its own cleanup, leaving rogue
    daemons behind.  The '> /dev/null 2>&1' suppresses the 'no process found'
    error that appears when the daemons are already dead.
    """
    while True:
        print_banner()
        print("Please select an operation mode:\n")
        print("  \033[91m[1] Launch Evil Twin Attack (Attack Mode)\033[0m")
        print("  \033[92m[2] Launch WIPS Radar (Defense Mode)\033[0m")
        print("  [3] Exit Framework\n")

        try:
            choice = input("Enter choice (1/2/3): ")
        except KeyboardInterrupt:
            print("\n[*] Shutting down framework. Goodbye!")
            os.system("sudo killall dnsmasq hostapd > /dev/null 2>&1")
            sys.exit(0)

        if choice == '1':
            run_attack()
        elif choice == '2':
            run_defense()
        elif choice == '3':
            print("\n[*] Shutting down framework. Goodbye!")
            os.system("sudo killall dnsmasq hostapd > /dev/null 2>&1")
            sys.exit(0)
        else:
            print("\n[!] Invalid choice. Please try again.")
            time.sleep(1)


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    # Both sub-tools need root to manipulate interfaces, run hostapd/dnsmasq,
    # and inject raw 802.11 frames via Scapy.  We enforce it here so the error
    # message is clear before any sub-tool is launched.
    if os.geteuid() != 0:
        print("This tool requires root privileges. Please run with 'sudo python3 main.py'")
        sys.exit(1)
    main()
