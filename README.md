# Evil Twin & WIPS Framework


## Group Members

| Name |
|------|
| Nadav Cohen |
| Sariel Moshe |

---

## Project Overview

A two-part wireless security framework built entirely with Python and standard Linux utilities (no pre-made attack suites):

- **`evil_twin.py`** — Performs a full Evil Twin attack: scans for nearby 802.11 networks, lets the operator select a target, identifies active clients, brings up a rogue AP that is indistinguishable from the legitimate one, deauthenticates the chosen victim, and captures their credentials through a captive portal.
- **`defense_tool.py`** — Wireless Intrusion Prevention System (WIPS): passively learns the legitimate network baseline, then monitors for Evil Twin indicators (SSID/OUI collision, channel anomaly, deauth flood) and actively kicks clients off any detected rogue AP.
- **`main.py`** — Single launcher menu; the only file that needs to be run directly.

---

## Hardware Requirements

Two USB wireless adapters that support **monitor mode** and **packet injection** are required to run the attack tool simultaneously (one for sniffing/deauth, one for broadcasting the rogue AP). Only one adapter is needed for the defense tool.

Adapters used in this project (available for borrowing during the course):

| Adapter |
|---------|
| EDUP AX3000 (EP-AX1672) |
| Tenda N150 |


> Verify monitor mode and injection support with `iw list` before use. Other chipsets may work but are not guaranteed.

---

## Dependencies

**OS:** Linux (tested on DragonOS and Ubuntu 22.04)  
**Python:** 3.8+

### Python packages

```
pip install -r requirements.txt
```

`requirements.txt` contains:
```
scapy>=2.5.0
flask>=3.0.0
```

### System packages

```bash
sudo apt install hostapd dnsmasq macchanger iw wireless-tools net-tools
```

---

## Installation & Setup

```bash
# 1. Clone or extract the project
cd evil_twin/

# 2. Install Python dependencies
pip install -r requirements.txt

# 3. Install system utilities (if not already present)
sudo apt install hostapd dnsmasq macchanger iw wireless-tools net-tools

# 4. Run the framework
sudo python3 main.py
```

> Root privileges are required. The tool enforces this at startup and will print an error if run without `sudo`.

---

## Usage

```
sudo python3 main.py
```

The main menu presents three options:

```
  [1] Launch Evil Twin Attack (Attack Mode)
  [2] Launch WIPS Radar (Defense Mode)
  [3] Exit Framework
```

### Attack mode (option 1)

1. Select which adapter to use as the **attack interface** (monitor + deauth) and which as the **AP interface** (broadcasts the rogue network).
2. A 60-second channel-hopping scan discovers all nearby networks. Select the target.
3. A 20-second scan identifies active clients on the target AP. Select the victim.
4. The Evil Twin AP comes up automatically (hostapd + dnsmasq + captive portal).
5. Deauth frames are sent to the victim until they connect to the rogue AP.
6. Captured credentials are written to `stolen_credentials.txt` and printed to the terminal in real time.

### Defense mode (option 2)

1. Select the monitor interface.
2. A 30-second passive learning phase builds a baseline of legitimate SSIDs and BSSIDs.
3. After learning, the tool monitors for three attack signatures:
   - **SSID/OUI collision** — same SSID from a BSSID with a different manufacturer prefix.
   - **Channel anomaly** — a known BSSID suddenly appearing on a different channel.
   - **Deauth flood** — more than 10 deauth frames from a single sender within 5 seconds.
4. When a rogue AP is detected, a burst of broadcast deauth frames is sent to it, kicking its clients off — without affecting the legitimate AP.

---

## File Structure

```
evil_twin/
├── main.py                  # Launcher menu (run this)
├── evil_twin.py             # Attack tool
├── defense_tool.py          # WIPS defense tool
├── portal.py                # Flask captive portal server
├── logo.png                 # Ariel University logo (served by the portal)
├── requirements.txt         # Python dependencies
├── stolen_credentials.txt   # Written at runtime by the portal
├── hostapd.conf             # Generated at runtime by evil_twin.py
└── dnsmasq.conf             # Generated at runtime by evil_twin.py
```

---

## Known Limitations

- **Two adapters required for attack mode.** A single card cannot simultaneously inject deauth frames (requires monitor mode) and broadcast a network (requires AP/managed mode). Attempting to use one adapter for both roles is not supported.
- **2.4 GHz only.** The channel hopper covers channels 1–13. 5 GHz networks are not scanned or cloned.
- **WPA2/WPA3 networks:** The Evil Twin AP broadcasts as an open network (no password). Victims on WPA2/WPA3 networks will see a security downgrade warning on some devices.
- **NetworkManager is disabled** during attack mode. SSH sessions or other network-dependent tools on the attacking machine will drop while the attack is running.
- **macchanger** must be installed for MAC spoofing to work. Without it, the rogue AP will not share the legitimate AP's BSSID.
- **Virtual machines:** Full hardware access to USB Wi-Fi adapters requires USB passthrough to be configured in the VM settings (VirtualBox: Devices → USB; VMware: VM → Removable Devices).
- The captive portal is HTTP only (port 80). HTTPS sites will fail to load, but most devices will redirect to port 80 on initial connection.
