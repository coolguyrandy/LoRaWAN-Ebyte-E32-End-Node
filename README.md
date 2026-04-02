# chirpstack-end-node

A ChirpStack-compatible Python LoRaWAN 1.0 end-node implementation.  The
device communicates with a LoRa transceiver module via **UART** and joins the
network using the standard **OTAA** (Over-The-Air Activation) process.

---

## Features

| Feature | Detail |
|---------|--------|
| LoRaWAN version | 1.0.4 |
| Activation | OTAA (JoinRequest / JoinAccept) |
| Transport | UART – binary length-prefixed framing |
| Crypto | AES-128-CMAC (MIC), AES-128-ECB (JoinAccept), counter-mode payload cipher |
| Session keys | NwkSKey & AppSKey derived from JoinAccept (§6.2.5) |
| Uplink frames | Confirmed or unconfirmed data up, incrementing FCntUp |
| Retry logic | Exponential back-off between join attempts |
| Supported regions | EU868, EU433, US915, AU915, AS923, KR920, IN865 |

---

## Project layout

```
chirpstack-end-node/
├── main.py               # Entry point – join + uplink loop
├── config.py             # Credentials & port settings  ← edit this
├── requirements.txt
├── lorawan/
│   ├── crypto.py         # AES-128 primitives, MIC, key derivation, payload cipher
│   ├── messages.py       # JoinRequest / JoinAccept / uplink frame construction
│   └── otaa.py           # OTAA join state machine
├── uart/
│   └── driver.py         # UART driver (length-prefixed binary framing)
└── tests/
    └── test_lorawan.py   # 40 unit tests (no hardware required)
```

---

## Quick start

### 1. Install dependencies

```bash
pip install -r requirements.txt
```

### 2. Configure credentials

Edit **`config.py`** and fill in the values from your ChirpStack tenant:

```python
DEV_EUI  = "0102030405060708"   # 64-bit Device EUI (big-endian hex)
JOIN_EUI = "0102030405060708"   # 64-bit Join/App EUI (big-endian hex)
APP_KEY  = "0102030405060708..."# 128-bit Application Key (hex)

SERIAL_PORT     = "/dev/ttyUSB0"  # serial device connected to LoRa module
SERIAL_BAUDRATE = 115200
```

### 3. Run

```bash
python main.py
```

The node will:

1. Open the UART port.
2. Send a **JoinRequest** and wait in the RX1/RX2 windows for a **JoinAccept**.
3. On success, print the derived `DevAddr`, `NwkSKey`, and `AppSKey`.
4. Enter a loop that transmits an **unconfirmed uplink** (FPort 1, 4-byte Unix
   timestamp payload) every 60 seconds.

---

## UART wire framing

The driver uses a simple **2-byte big-endian length header** followed by the
raw LoRaWAN PHY payload:

```
┌─────────┬──────────────────────────────────┐
│ 2 bytes │  N bytes                         │
│ length  │  LoRaWAN PHY frame (plain bytes) │
└─────────┴──────────────────────────────────┘
```

This framing is easy to implement in embedded firmware and is collision-free.
Adjust `uart/driver.py` if your module uses a different protocol (e.g. AT
commands, SLIP, HDLC).

---

## Running the tests

```bash
pip install pytest
python -m pytest tests/ -v
```

All 40 tests run without hardware and complete in under one second.

---

## ChirpStack device registration

1. Log in to your ChirpStack instance.
2. Create a **Device Profile** with *LoRaWAN MAC version* = 1.0.4 and
   *Supports OTAA* enabled.
3. Add a **Device** using the `DEV_EUI` from `config.py`.
4. Under *OTAA keys*, set the **Application key** to the `APP_KEY` value.
5. Set `JOIN_EUI` in `config.py` to match the *JoinEUI* shown in ChirpStack
   (or leave it at the default if your network server ignores it).
