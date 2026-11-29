<div align="center">

<img src="./banner.jpg" alt="Hardened P2P Chat" width="100%" />

<p>
  <img src="https://img.shields.io/badge/Python-3.9+-3776AB?style=for-the-badge&logo=python&logoColor=white" />
  <img src="https://img.shields.io/badge/Tor-Snowflake-7D4698?style=for-the-badge&logo=torproject&logoColor=white" />
  <img src="https://img.shields.io/badge/Debian-11+-A81D33?style=for-the-badge&logo=debian&logoColor=white" />
  <img src="https://img.shields.io/badge/License-MIT-00E5A3?style=for-the-badge" />
</p>

</div>

### 📖 Overview

**Hardened P2P Chat** is a Debian-native, zero-trust peer-to-peer encrypted chat that hides **content**, **destination**, and **the fact that Tor is being used**. Two peers who exchange a small out-of-band bundle over a trusted channel can hold a forward-secret, deniable conversation resistant to passive traffic analysis.

> **Honesty first:** No software guarantees anonymity against a global passive adversary. For higher assurance, run inside **Tails** or **Whonix**.

---

### ✨ Features

- ❄️ **Tor + Snowflake Transport** — Domain-fronted WebRTC traffic that blends in with ordinary web calls.
- 🧅 **v3 Onion + x25519 Client Auth** — Tor will not even serve the descriptor without the client's private key.
- 🔐 **X3DH + Double Ratchet** — Pure-Python end-to-end encryption providing forward secrecy and deniability.
- 📦 **Traffic Analysis Resistance** — Fixed `1024-byte` cells with WTF-PAD-style adaptive padding to defeat size/timing correlation.

---

### 📦 Installation

Requires **Debian 11+ (amd64)**, **Python 3.9+**, and `sudo` privileges.

```bash
git clone https://github.com/Senku-San101/Hardened-P2P-Chat.git zt-chat
cd zt-chat
sudo ./install.sh
```

> `install.sh` is idempotent — it installs `tor`, `snowflake-client`, creates a Python virtualenv, and initializes `~/.zt-chat` (`0700`).

---

### 🚀 Usage

```bash
./run.sh
```

- **Receiver:** Launches Tor over Snowflake, publishes a v3 onion service, and prints the out-of-band bundle (`onion:auth_privkey:fingerprint`) + QR code to share over a trusted channel.
- **Sender:** Pastes the OOB bundle, verifies the receiver's identity fingerprint, runs X3DH, and starts the Double Ratchet session. Type `/quit` to exit.

---

### 📄 License

Licensed under the [MIT License](./LICENSE).
