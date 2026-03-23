"""
uart/driver.py – UART driver for communicating with a LoRa transceiver module.

The driver wraps a pyserial Serial instance and provides two low-level
primitives used by the LoRaWAN stack:

  * transmit(payload: bytes) -> None
      Send a raw LoRaWAN PHY payload over the air via the transceiver.

  * receive(timeout: float) -> bytes | None
      Block until a raw LoRaWAN PHY payload is received (or timeout fires).

Wire framing
────────────
Many UART-connected LoRa modules (e.g. Ebyte E22, RAK3172 in binary mode,
custom STM32 + SX126x firmware) use a simple length-prefixed binary frame:

    ┌─────────┬──────────────────────────────┐
    │  2 bytes│  N bytes                     │
    │  length │  payload  (LoRaWAN PHY frame)│
    └─────────┴──────────────────────────────┘

    • length is a 16-bit big-endian unsigned integer equal to len(payload).

This framing is straightforward, collision-free, and easy to implement in
embedded firmware.  Adjust _frame() / _read_frame() if your module uses a
different wire format (e.g. SLIP, HDLC, AT commands).
"""

import logging
import struct
import time
from typing import Optional

import serial

logger = logging.getLogger(__name__)

# Maximum supported PHY payload length (LoRaWAN DR0 EU868 = 51 bytes, but
# higher data-rates allow up to 250 bytes; 256 is a safe upper bound).
_MAX_PAYLOAD = 256


class UartDriverError(Exception):
    """Raised when the UART driver encounters an unrecoverable error."""


class UartDriver:
    """Length-prefixed binary UART driver for a LoRa transceiver module."""

    def __init__(self, port: str, baudrate: int = 115200, timeout: float = 5.0) -> None:
        """Open the serial port.

        Args:
            port:     Serial device path, e.g. ``"/dev/ttyUSB0"`` or ``"COM3"``.
            baudrate: Baud rate; must match the transceiver module firmware.
            timeout:  Default read timeout in seconds (overridden per call).

        Raises:
            UartDriverError: If the port cannot be opened.
        """
        try:
            self._serial = serial.Serial(
                port=port,
                baudrate=baudrate,
                bytesize=serial.EIGHTBITS,
                parity=serial.PARITY_NONE,
                stopbits=serial.STOPBITS_ONE,
                timeout=timeout,
            )
        except serial.SerialException as exc:
            raise UartDriverError(f"Failed to open serial port '{port}': {exc}") from exc

        logger.info("UART driver opened: port=%s baudrate=%d", port, baudrate)

    # ------------------------------------------------------------------ #
    # Public API
    # ------------------------------------------------------------------ #

    def transmit(self, payload: bytes) -> None:
        """Transmit a raw LoRaWAN PHY payload through the transceiver.

        Args:
            payload: Raw bytes of the LoRaWAN physical-layer frame (already
                     MIC-authenticated and encrypted by the LoRaWAN stack).

        Raises:
            ValueError:       If *payload* is empty or exceeds 256 bytes.
            UartDriverError:  If the write fails.
        """
        if not payload:
            raise ValueError("payload must not be empty")
        if len(payload) > _MAX_PAYLOAD:
            raise ValueError(
                f"payload length {len(payload)} exceeds maximum {_MAX_PAYLOAD}"
            )

        frame = self._frame(payload)
        logger.debug("TX %d bytes: %s", len(payload), payload.hex())
        try:
            self._serial.write(frame)
            self._serial.flush()
        except serial.SerialException as exc:
            raise UartDriverError(f"Serial write error: {exc}") from exc

    def receive(self, timeout: float) -> Optional[bytes]:
        """Wait for a raw LoRaWAN PHY payload from the transceiver.

        Args:
            timeout: Maximum time to wait in seconds.

        Returns:
            Raw bytes of the received LoRaWAN physical-layer frame, or
            ``None`` if the timeout expired before a complete frame arrived.

        Raises:
            UartDriverError: If a framing error is detected.
        """
        self._serial.timeout = timeout
        deadline = time.monotonic() + timeout

        try:
            payload = self._read_frame(deadline)
        except serial.SerialException as exc:
            raise UartDriverError(f"Serial read error: {exc}") from exc

        if payload is not None:
            logger.debug("RX %d bytes: %s", len(payload), payload.hex())
        return payload

    def close(self) -> None:
        """Close the underlying serial port."""
        self._serial.close()
        logger.info("UART driver closed")

    # ------------------------------------------------------------------ #
    # Context manager support
    # ------------------------------------------------------------------ #

    def __enter__(self) -> "UartDriver":
        return self

    def __exit__(self, *_: object) -> None:
        self.close()

    # ------------------------------------------------------------------ #
    # Internal helpers
    # ------------------------------------------------------------------ #

    @staticmethod
    def _frame(payload: bytes) -> bytes:
        """Wrap *payload* in a 2-byte big-endian length header."""
        return struct.pack(">H", len(payload)) + payload

    def _read_frame(self, deadline: float) -> Optional[bytes]:
        """Read one length-prefixed frame from the serial port.

        Returns ``None`` if the deadline expires before a full frame is read.
        """
        # Read 2-byte length header
        header = self._read_exactly(2, deadline)
        if header is None:
            return None

        (length,) = struct.unpack(">H", header)
        if length == 0 or length > _MAX_PAYLOAD:
            raise UartDriverError(
                f"Received invalid frame length: {length}. "
                "Possible framing error or wrong baud rate."
            )

        # Read payload
        payload = self._read_exactly(length, deadline)
        if payload is None:
            raise UartDriverError(
                f"Incomplete frame: expected {length} bytes but timed out"
            )
        return payload

    def _read_exactly(self, n: int, deadline: float) -> Optional[bytes]:
        """Read exactly *n* bytes, respecting *deadline*.

        Returns ``None`` if the deadline expires before *n* bytes arrive.
        """
        buf = bytearray()
        while len(buf) < n:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            self._serial.timeout = remaining
            chunk = self._serial.read(n - len(buf))
            if not chunk:
                # Timeout during read
                return None
            buf.extend(chunk)
        return bytes(buf)
