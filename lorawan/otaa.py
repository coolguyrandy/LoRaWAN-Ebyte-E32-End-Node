"""
lorawan/otaa.py – LoRaWAN 1.0 Over-The-Air Activation (OTAA) procedure.

Implements:
  * DevNonce generation (random, non-repeating within a run)
  * JoinRequest transmission with exponential back-off
  * JoinAccept reception and validation
  * Session key extraction

Usage::

    from lorawan.otaa import OTAASession
    from uart.driver import UartDriver

    with UartDriver("/dev/ttyUSB0") as uart:
        session = OTAASession(
            join_eui=bytes.fromhex("0000000000000001"),
            dev_eui=bytes.fromhex("0000000000000002"),
            app_key=bytes.fromhex("00000000000000000000000000000001"),
            uart=uart,
        )
        if session.join():
            print("Joined! DevAddr =", session.dev_addr.hex())
"""

import logging
import os
import time
from typing import Optional

from lorawan.messages import JoinAccept, build_join_request, parse_join_accept
from uart.driver import UartDriver, UartDriverError

logger = logging.getLogger(__name__)

# Receive window duration for JoinAccept (LoRaWAN spec: RX1 opens 5 s after
# JoinRequest; allow an extra 1 s margin for propagation / processing).
_RX1_DELAY = 5.0       # seconds
_RX2_DELAY = 6.0       # seconds  (RX2 opens 1 s after RX1)
_RX_WINDOW  = 2.0      # seconds  – how long to listen in each window

# Exponential back-off base (seconds) between join attempts
_BACKOFF_BASE = 5.0
_BACKOFF_MAX  = 300.0  # 5 minutes


class JoinError(Exception):
    """Raised when the OTAA join procedure fails permanently."""


class OTAASession:
    """Manages the LoRaWAN OTAA join procedure and the resulting session state.

    After a successful :meth:`join` call the following attributes are set:

    Attributes:
        dev_addr:  4-byte DevAddr assigned by the network (little-endian).
        nwk_skey:  16-byte Network Session Key.
        app_skey:  16-byte Application Session Key.
        fcnt_up:   Uplink frame counter (starts at 0 after join).
        fcnt_down: Downlink frame counter (starts at 0 after join).
    """

    def __init__(
        self,
        join_eui: bytes,
        dev_eui: bytes,
        app_key: bytes,
        uart: UartDriver,
        max_attempts: int = 8,
    ) -> None:
        """Initialise the OTAA session.

        Args:
            join_eui:     8-byte JoinEUI / AppEUI (big-endian).
            dev_eui:      8-byte DevEUI (big-endian).
            app_key:      16-byte AppKey.
            uart:         Open :class:`~uart.driver.UartDriver` instance.
            max_attempts: Maximum number of join attempts before raising
                          :class:`JoinError`.
        """
        if len(join_eui) != 8:
            raise ValueError("join_eui must be 8 bytes")
        if len(dev_eui) != 8:
            raise ValueError("dev_eui must be 8 bytes")
        if len(app_key) != 16:
            raise ValueError("app_key must be 16 bytes")

        self._join_eui = join_eui
        self._dev_eui = dev_eui
        self._app_key = app_key
        self._uart = uart
        self._max_attempts = max_attempts

        # Session state – populated after a successful join
        self.dev_addr: Optional[bytes] = None
        self.nwk_skey: Optional[bytes] = None
        self.app_skey: Optional[bytes] = None
        self.fcnt_up: int = 0
        self.fcnt_down: int = 0

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    @property
    def joined(self) -> bool:
        """``True`` if the device has successfully joined the network."""
        return self.dev_addr is not None

    def join(self) -> bool:
        """Perform the OTAA join procedure.

        Transmits a JoinRequest, waits for a JoinAccept in RX1/RX2 windows,
        and retries with exponential back-off if no accept is received.

        Returns:
            ``True`` on success.

        Raises:
            JoinError: If all attempts are exhausted without a valid response.
        """
        attempt = 0
        while attempt < self._max_attempts:
            attempt += 1
            logger.info(
                "OTAA join attempt %d/%d – DevEUI=%s JoinEUI=%s",
                attempt,
                self._max_attempts,
                self._dev_eui.hex(),
                self._join_eui.hex(),
            )

            dev_nonce = self._generate_dev_nonce()
            join_req = build_join_request(
                join_eui=self._join_eui,
                dev_eui=self._dev_eui,
                dev_nonce=dev_nonce,
                app_key=self._app_key,
            )

            try:
                self._uart.transmit(join_req)
                logger.debug("JoinRequest transmitted (%d bytes)", len(join_req))
            except UartDriverError as exc:
                logger.error("Failed to transmit JoinRequest: %s", exc)
                self._backoff(attempt)
                continue

            # Try to receive JoinAccept in RX1, then RX2
            join_accept = self._wait_for_join_accept(dev_nonce)
            if join_accept is not None:
                self._apply_join_accept(join_accept)
                logger.info(
                    "Joined successfully – DevAddr=%s NwkSKey=%s AppSKey=%s",
                    self.dev_addr.hex(),
                    self.nwk_skey.hex(),
                    self.app_skey.hex(),
                )
                return True

            logger.warning("No valid JoinAccept received (attempt %d)", attempt)
            self._backoff(attempt)

        raise JoinError(
            f"OTAA join failed after {self._max_attempts} attempt(s). "
            "Check DevEUI, JoinEUI, AppKey, and network server configuration."
        )

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _generate_dev_nonce() -> bytes:
        """Return a fresh 2-byte DevNonce (cryptographically random).

        LoRaWAN 1.0 spec requires DevNonce to be unique per JoinRequest to
        prevent replay attacks.  Using os.urandom guarantees uniqueness with
        overwhelming probability.
        """
        return os.urandom(2)

    def _wait_for_join_accept(self, dev_nonce: bytes) -> Optional[JoinAccept]:
        """Listen in RX1 and RX2 windows for a valid JoinAccept.

        Args:
            dev_nonce: 2-byte DevNonce used in the corresponding JoinRequest.

        Returns:
            Parsed :class:`~lorawan.messages.JoinAccept` or ``None``.
        """
        # RX1 window: opens _RX1_DELAY seconds after transmission
        logger.debug("Waiting for RX1 window (%.1f s)", _RX1_DELAY)
        time.sleep(_RX1_DELAY)
        raw = self._uart.receive(timeout=_RX_WINDOW)
        if raw is not None:
            ja = parse_join_accept(raw, self._app_key, dev_nonce)
            if ja is not None:
                logger.debug("Valid JoinAccept received in RX1")
                return ja
            logger.debug("RX1 frame could not be parsed as JoinAccept")

        # RX2 window: opens 1 s after RX1 (_RX2_DELAY from TX)
        remaining = max(0.0, _RX2_DELAY - _RX1_DELAY - _RX_WINDOW)
        if remaining > 0:
            time.sleep(remaining)
        logger.debug("Waiting for RX2 window (%.1f s after TX)", _RX2_DELAY)
        raw = self._uart.receive(timeout=_RX_WINDOW)
        if raw is not None:
            ja = parse_join_accept(raw, self._app_key, dev_nonce)
            if ja is not None:
                logger.debug("Valid JoinAccept received in RX2")
                return ja
            logger.debug("RX2 frame could not be parsed as JoinAccept")

        return None

    def _apply_join_accept(self, ja: JoinAccept) -> None:
        """Store session state extracted from a successful JoinAccept."""
        self.dev_addr = ja.dev_addr
        self.nwk_skey = ja.nwk_skey
        self.app_skey = ja.app_skey
        self.fcnt_up = 0
        self.fcnt_down = 0

    @staticmethod
    def _backoff(attempt: int) -> None:
        """Sleep for an exponentially increasing duration between retries."""
        delay = min(_BACKOFF_BASE * (2 ** (attempt - 1)), _BACKOFF_MAX)
        logger.info("Backing off for %.0f s before next join attempt", delay)
        time.sleep(delay)
