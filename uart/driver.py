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
Raw LoRaWAN PHY payloads are transmitted and received without any additional
framing header.  The bytes written to (or read from) the serial port are the
LoRaWAN PHY frame bytes verbatim.
"""

import logging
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
    """UART driver for a LoRa transceiver module."""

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
        """Return *payload* unchanged; no length header is prepended."""
        return payload

    def _read_frame(self, deadline: float) -> Optional[bytes]:
        """Read one raw frame from the serial port.

        Waits for the first byte to arrive within *deadline*, then reads all
        bytes currently buffered in the serial receive buffer to form the frame.
        Frame boundaries rely on the transceiver having buffered the complete
        PHY payload before outputting bytes over UART.

        Returns ``None`` if the deadline expires before any data is received.

        Raises:
            UartDriverError: If the received frame exceeds ``_MAX_PAYLOAD`` bytes.
        """
        # Wait for the first byte within the deadline
        first = self._read_exactly(1, deadline)
        if first is None:
            return None

        # Read all bytes currently in the receive buffer
        buf = bytearray(first)
        in_waiting = self._serial.in_waiting
        if in_waiting > 0:
            extra = self._serial.read(in_waiting)
            buf.extend(extra)

        if len(buf) > _MAX_PAYLOAD:
            raise UartDriverError(
                f"Received frame length {len(buf)} exceeds maximum {_MAX_PAYLOAD}"
            )

        return bytes(buf)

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
