"""
main.py – Entry point for the ChirpStack-compatible LoRa end node.

This script:
  1. Opens a UART connection to the LoRa transceiver.
  2. Performs OTAA join using credentials from config.py.
  3. Sends a periodic uplink data frame once joined.

Adjust the settings in config.py before running.

Usage::

    python main.py
"""

import logging
import struct
import sys
import time

import config
from lorawan.messages import build_uplink_frame
from lorawan.otaa import JoinError, OTAASession
from uart.driver import UartDriver, UartDriverError

# ------------------------------------------------------------------ #
# Logging setup
# ------------------------------------------------------------------ #

logging.basicConfig(
    level=logging.DEBUG,
    format="%(asctime)s [%(levelname)s] %(name)s: %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%S",
    stream=sys.stdout,
)
logger = logging.getLogger(__name__)

# ------------------------------------------------------------------ #
# Uplink interval (seconds) – edit to suit your application
# ------------------------------------------------------------------ #

UPLINK_INTERVAL = 60  # seconds between uplink transmissions
FPORT = 1             # application FPort (1–223)


def main() -> int:
    """Run the LoRa end node.  Returns 0 on clean exit, 1 on fatal error."""

    # Convert hex credentials from config to bytes
    try:
        join_eui = bytes.fromhex(config.JOIN_EUI)
        dev_eui  = bytes.fromhex(config.DEV_EUI)
        app_key  = bytes.fromhex(config.APP_KEY)
    except ValueError as exc:
        logger.error("Invalid credential hex string in config.py: %s", exc)
        return 1

    if join_eui == bytes(8):
        logger.warning(
            "JOIN_EUI in config.py is all-zeros – please set a real value."
        )
    if dev_eui == bytes(8):
        logger.warning(
            "DEV_EUI in config.py is all-zeros – please set a real value."
        )
    if app_key == bytes(16):
        logger.warning(
            "APP_KEY in config.py is all-zeros – please set a real value."
        )

    # Open UART
    try:
        uart = UartDriver(
            port=config.SERIAL_PORT,
            baudrate=config.SERIAL_BAUDRATE,
            timeout=config.SERIAL_TIMEOUT,
        )
    except UartDriverError as exc:
        logger.error("Cannot open serial port: %s", exc)
        return 1

    with uart:
        # OTAA join
        session = OTAASession(
            join_eui=join_eui,
            dev_eui=dev_eui,
            app_key=app_key,
            uart=uart,
            max_attempts=config.MAX_JOIN_ATTEMPTS,
        )

        try:
            session.join()
        except JoinError as exc:
            logger.error("OTAA join failed: %s", exc)
            return 1

        logger.info(
            "Network joined. DevAddr=%s  NwkSKey=%s  AppSKey=%s",
            session.dev_addr.hex(),
            session.nwk_skey.hex(),
            session.app_skey.hex(),
        )

        # ------------------------------------------------------------------ #
        # Main uplink loop
        # ------------------------------------------------------------------ #
        logger.info("Entering uplink loop (interval=%d s, FPort=%d)", UPLINK_INTERVAL, FPORT)
        while True:
            # Build a simple demonstration payload: current Unix timestamp (4 bytes BE)
            timestamp = int(time.time())
            payload = struct.pack(">I", timestamp)

            frame = build_uplink_frame(
                dev_addr=session.dev_addr,
                nwk_skey=session.nwk_skey,
                app_skey=session.app_skey,
                fcnt_up=session.fcnt_up,
                fport=FPORT,
                payload=payload,
            )

            try:
                uart.transmit(frame)
                logger.info(
                    "Uplink FCntUp=%d payload=%s", session.fcnt_up, payload.hex()
                )
                session.fcnt_up += 1
            except UartDriverError as exc:
                logger.error("Failed to transmit uplink: %s", exc)

            time.sleep(UPLINK_INTERVAL)

    return 0


if __name__ == "__main__":
    sys.exit(main())
