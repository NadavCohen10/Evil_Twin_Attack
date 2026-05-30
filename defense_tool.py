# defense_tool.py — Wireless Intrusion Prevention System (WIPS)
#
# Monitors the air for Evil Twin attack indicators and responds actively.
#
# Detection methods:
#   1. SSID collision with OUI mismatch — the primary Evil Twin signature.
#      Same SSID broadcast from a BSSID whose manufacturer prefix (OUI) differs
#      from all known legitimate APs for that SSID.
#   2. Channel anomaly — a known BSSID suddenly appears on a different channel,
#      which happens when an attacker spoofs the BSSID but uses the wrong channel.
#   3. Deauth flood — a high rate of deauthentication frames from one sender,
#      which is the standard precursor to an Evil Twin attack.
#
# Prevention:
#   When a rogue AP is detected, a burst of broadcast deauth frames is sent to
#   kick all clients off the Evil Twin — without touching the legitimate AP.
#
# To avoid false positives, a 30-second passive learning phase runs first so the
# tool can distinguish legitimate multi-AP networks (e.g. university campuses)
# from actual rogue APs.

from scapy.all import *
import os
import subprocess
import threading
import time
import signal


# ---------------------------------------------------------------------------
# Interface selection
# ---------------------------------------------------------------------------

def list_wireless_interfaces():
    """Query 'iw dev' and return the names of all wireless interfaces."""
    result = subprocess.run(["iw", "dev"], capture_output=True, text=True)
    ifaces = []
    for line in result.stdout.splitlines():
        line = line.strip()
        if line.startswith("Interface "):
            ifaces.append(line.split()[1])
    return ifaces

def select_interface():
    """Display all available wireless interfaces and let the user pick one.

    Only one interface is needed for defense — it stays in monitor mode
    to passively capture all 802.11 frames in the area.
    """
    ifaces = list_wireless_interfaces()
    if not ifaces:
        print("[!] No wireless interfaces found.")
        exit()

    print("\n--- Available Wireless Interfaces ---")
    for i, iface in enumerate(ifaces):
        print(f"  [{i}] {iface}")

    try:
        choice = int(input("\nSelect defense/monitor interface: "))
        return ifaces[choice]
    except (ValueError, IndexError):
        print("Invalid selection.")
        exit()

def get_iface_mac(iface):
    """Read the MAC address of the chosen interface from the kernel sysfs.

    We use this to filter out deauth frames that we sent ourselves —
    otherwise the prevention bursts would trigger our own flood detection.
    """
    try:
        with open(f"/sys/class/net/{iface}/address") as f:
            return f.read().strip().lower()
    except Exception:
        return None


# ---------------------------------------------------------------------------
# Baseline fingerprint tables
# ---------------------------------------------------------------------------

# bssid -> (ssid, channel)
# Populated during the learning phase and used to detect channel anomalies:
# if a BSSID we know suddenly appears on a different channel, it is suspicious.
bssid_fingerprints = {}

# ssid -> set of known BSSIDs
# Populated during learning. After learning, any new BSSID for a known SSID
# is evaluated — if its OUI differs from all known BSSIDs it is flagged.
ssid_to_bssids = {}

# Set of BSSIDs we have already acted on.
# Prevents the same rogue AP from triggering a new alert and prevention burst
# on every beacon it sends (beacons arrive ~10 times per second).
alerted_bssids = set()

# sender MAC -> list of recent timestamps
# Used for the deauth flood detector: we keep a sliding window of timestamps
# and alert when the count exceeds the threshold within the window.
deauth_timestamps = {}
DEAUTH_THRESHOLD = 10   # frames from one sender within DEAUTH_WINDOW = flood
DEAUTH_WINDOW    = 5    # seconds

LEARNING_SECONDS = 30   # how long to passively observe before enabling alerts
learning_done    = False


# ---------------------------------------------------------------------------
# Prevention
# ---------------------------------------------------------------------------

def prevent_attack(fake_bssid, fake_channel, defense_iface):
    """Kick all clients off the rogue AP by flooding it with broadcast deauth frames.

    How it works:
      - Switch our interface to the rogue AP's channel so our frames reach its clients.
      - Craft a Dot11Deauth frame with:
          addr1 = ff:ff:ff:ff:ff:ff  (broadcast — targets ALL associated clients)
          addr2 = fake_bssid          (spoofed as the rogue AP — clients accept it)
          addr3 = fake_bssid          (BSSID field)
      - Send 100 frames in quick succession to ensure delivery.
    The legitimate AP on its original channel is unaffected.
    This function is called in a daemon thread so it does not block detection.
    """
    print(f"\n[*] PREVENTION — channel {fake_channel}, rogue AP {fake_bssid}")

    os.system(f"iwconfig {defense_iface} channel {fake_channel} > /dev/null 2>&1")

    dot11  = Dot11(addr1="ff:ff:ff:ff:ff:ff", addr2=fake_bssid, addr3=fake_bssid)
    packet = RadioTap()/dot11/Dot11Deauth(reason=7)
    sendp(packet, iface=defense_iface, count=100, inter=0.05, verbose=0)

    print("[+] Prevention burst sent.")


# ---------------------------------------------------------------------------
# Detection helpers
# ---------------------------------------------------------------------------

def oui(mac):
    """Return the OUI (Organizationally Unique Identifier) of a MAC address.

    The OUI is the first 3 bytes (6 hex characters + 2 colons = 8 chars).
    Example: '58:fb:96:5e:46:90' → '58:fb:96'
    All network cards from the same manufacturer share the same OUI.
    An Evil Twin AP built from a laptop's Wi-Fi card will typically have a
    different OUI than the university's Aruba/Cisco/Ruckus APs.
    """
    return mac.lower()[:8]

def get_channel(packet):
    """Extract the operating channel from the DS Parameter Set IE (ID 3) in a beacon."""
    if packet.haslayer(Dot11Elt):
        p = packet[Dot11Elt]
        while isinstance(p, Dot11Elt):
            if p.ID == 3:
                try: return int(p.info[0])
                except: pass
            p = p.payload
    return None


# ---------------------------------------------------------------------------
# Main detection callback
# ---------------------------------------------------------------------------

def monitor_defense(packet, defense_iface, own_mac):
    """Called by Scapy's sniff() for every captured frame.

    Beacon frame analysis (Dot11Beacon):
      During the learning phase we just record every SSID/BSSID/channel we see.
      After learning, we compare new beacons against the recorded baseline:

      Detection 1 — SSID collision with OUI mismatch:
        A university network like 'Ariel_University' has many legitimate APs all
        made by the same vendor (same OUI). When a rogue AP clones the SSID, it
        uses a laptop Wi-Fi card with a completely different OUI. We flag it only
        when the OUI does not match any known BSSID for that SSID — this eliminates
        false positives from legitimate multi-AP deployments.

      Detection 2 — Channel anomaly:
        Each AP broadcasts on a fixed channel. If we suddenly see a known BSSID
        on a different channel, someone is either spoofing that BSSID or the AP
        itself changed channels (rare). We flag and act on it.

    Deauth frame analysis (Dot11Deauth):
      A single deauth frame is completely normal (devices disconnect all the time).
      An Evil Twin attacker sends hundreds of them per second to force the victim
      off the real AP. We use a sliding-window rate counter: if the same sender
      exceeds DEAUTH_THRESHOLD frames within DEAUTH_WINDOW seconds we alert once.
      Frames sent by our own MAC (from prevent_attack) are silently ignored.
    """
    if packet.haslayer(Dot11Beacon):
        bssid = packet[Dot11].addr2
        try:
            ssid = packet[Dot11Elt].info.decode('utf-8', errors='ignore')
        except Exception:
            return
        if not ssid or ssid == '\x00' * len(ssid):
            ssid = "<Hidden>"

        channel = get_channel(packet)
        if channel is None:
            return

        # --- Detection 1: SSID collision with OUI mismatch ---
        if ssid != "<Hidden>" and learning_done:
            if ssid in ssid_to_bssids:
                if bssid not in ssid_to_bssids[ssid] and bssid not in alerted_bssids:
                    known_ouis = {oui(b) for b in ssid_to_bssids[ssid]}
                    if oui(bssid) not in known_ouis:
                        # Different manufacturer = strong Evil Twin indicator
                        print(f"\n[!!!] EVIL TWIN DETECTED — '{ssid}' from BSSID {bssid} (OUI mismatch)")
                        print(f"      Known OUIs: {known_ouis} | Rogue OUI: {oui(bssid)}")
                        alerted_bssids.add(bssid)
                        ssid_to_bssids[ssid].add(bssid)
                        threading.Thread(
                            target=prevent_attack,
                            args=(bssid, channel, defense_iface),
                            daemon=True
                        ).start()
                    else:
                        # Same OUI — almost certainly a legitimate additional AP
                        ssid_to_bssids[ssid].add(bssid)
            else:
                ssid_to_bssids[ssid] = {bssid}

        elif ssid != "<Hidden>" and not learning_done:
            # Learning phase: record without alerting
            ssid_to_bssids.setdefault(ssid, set()).add(bssid)

        # --- Detection 2: Channel anomaly ---
        if bssid in bssid_fingerprints:
            _, orig_channel = bssid_fingerprints[bssid]
            if channel != orig_channel and bssid not in alerted_bssids and learning_done:
                print(f"\n[!!!] CHANNEL ANOMALY — {bssid} ({ssid}) moved ch{orig_channel} → ch{channel}")
                alerted_bssids.add(bssid)
                threading.Thread(
                    target=prevent_attack,
                    args=(bssid, channel, defense_iface),
                    daemon=True
                ).start()
        else:
            bssid_fingerprints[bssid] = (ssid, channel)

    # --- Detection 3: Deauth flood ---
    if packet.haslayer(Dot11Deauth):
        sender = packet[Dot11].addr2
        target = packet[Dot11].addr1
        if not sender or sender.lower() == own_mac:
            return  # ignore frames we sent ourselves during prevention

        now = time.time()
        timestamps = deauth_timestamps.setdefault(sender, [])
        timestamps.append(now)
        # Prune timestamps older than the sliding window
        deauth_timestamps[sender] = [t for t in timestamps if now - t <= DEAUTH_WINDOW]
        count = len(deauth_timestamps[sender])
        # Alert exactly once when the threshold is first crossed (count == threshold,
        # not >= threshold, to avoid printing the same alert on every subsequent frame)
        if count == DEAUTH_THRESHOLD:
            print(f"\n[!!!] DEAUTH FLOOD — {sender} → {target} ({count} frames in {DEAUTH_WINDOW}s)")


# ---------------------------------------------------------------------------
# Entry point
# ---------------------------------------------------------------------------

if __name__ == "__main__":
    print("=" * 50)
    print("   WIPS — Wireless Intrusion Prevention System")
    print("=" * 50)

    DEFENSE_IFACE = select_interface()
    OWN_MAC       = get_iface_mac(DEFENSE_IFACE) or ""

    print(f"\n[*] Monitoring on {DEFENSE_IFACE} (MAC: {OWN_MAC})")
    print(f"[*] Learning baseline for {LEARNING_SECONDS} seconds — no alerts yet...\n")

    # Phase 1 — Passive learning: sniff with a timeout to build the baseline.
    # sniff(store=0) discards captured packets immediately to save memory.
    sniff(iface=DEFENSE_IFACE,
          prn=lambda p: monitor_defense(p, DEFENSE_IFACE, OWN_MAC),
          timeout=LEARNING_SECONDS,
          store=0)
    signal.signal(signal.SIGINT, signal.default_int_handler)  # restore after scapy hijacks it

    learning_done = True
    print(f"[*] Baseline complete — {len(ssid_to_bssids)} SSIDs, {len(bssid_fingerprints)} BSSIDs learned.")
    print("[*] Now monitoring for anomalies. Press Ctrl+C to stop.\n")

    # Phase 2 — Active monitoring: sniff indefinitely, alert on any anomaly.
    try:
        sniff(iface=DEFENSE_IFACE,
              prn=lambda p: monitor_defense(p, DEFENSE_IFACE, OWN_MAC),
              store=0)
    except KeyboardInterrupt:
        print("\n[*] Defense system stopped.")
