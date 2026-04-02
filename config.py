"""
Configuration for the LoRaWAN end node.

Edit the values below to match your device credentials as registered in
ChirpStack (or any LoRaWAN Network Server that supports LoRaWAN 1.0.x).

All multi-byte values are expressed as hex strings.  They are stored in the
byte order used on the air / in ChirpStack:
  - DEV_EUI  – big-endian  (MSB first), e.g. "0102030405060708"
  - JOIN_EUI – big-endian  (MSB first), also called AppEUI in LoRaWAN 1.0
  - APP_KEY  – big-endian  (MSB first), 128-bit AES root key
"""

# ------------------------------------------------------------------ #
# Device credentials – replace with values from your ChirpStack tenant
# ------------------------------------------------------------------ #

# 64-bit globally unique device identifier (big-endian hex string)
DEV_EUI: str = "0000000000000000"

# 64-bit join / application EUI (big-endian hex string)
JOIN_EUI: str = "0000000000000000"

# 128-bit AES application key (big-endian hex string)
APP_KEY: str = "00000000000000000000000000000000"

# ------------------------------------------------------------------ #
# UART / serial port settings
# ------------------------------------------------------------------ #

# Serial port connected to the LoRa transceiver module
# Linux examples : "/dev/ttyUSB0", "/dev/ttyAMA0"
# Windows example: "COM3"
SERIAL_PORT: str = "/dev/ttyUSB0"

# Baud rate expected by the transceiver module
SERIAL_BAUDRATE: int = 115200

# Seconds to wait for a response from the transceiver
SERIAL_TIMEOUT: float = 5.0

# ------------------------------------------------------------------ #
# LoRaWAN / RF settings
# ------------------------------------------------------------------ #

# LoRaWAN regional parameters plan.
# Supported values: "EU868", "EU433", "US915", "AU915", "AS923", "KR920", "IN865"
#
# EU433 regional parameters (433 MHz ISM band):
#   - Frequency band  : 433.05–434.79 MHz
#   - Default channels: 433.175, 433.375, 433.575 MHz
#   - Default data rate: DR0 = SF12 / 125 kHz (same index mapping as EU868)
#   - Duty cycle      : ≤10 % per sub-band (EU 433 MHz ISM regulations)
#
# Regional channel plans and duty-cycle enforcement are handled by the
# network server and/or the transceiver module firmware; this application
# layer is region-agnostic.
REGION: str = "EU868"

# Data-rate index used for the first JoinRequest transmission.
# For EU868/EU433 DR0 = SF12/125 kHz (longest range, slowest).
# Reserved for future use: configurable data-rate selection.
JOIN_DR: int = 0

# Maximum number of join attempts before giving up
MAX_JOIN_ATTEMPTS: int = 8
