"""
tests/test_lorawan.py – Unit tests for the LoRaWAN implementation.

Tests cover:
  * Crypto primitives (MIC, AES round-trip, key derivation, payload cipher)
  * Message construction and parsing (JoinRequest, JoinAccept, uplink frame)
  * OTAA session logic (mocked UART)
  * UART driver framing helpers (no real serial port needed)
"""

import struct
import unittest
from unittest.mock import MagicMock, patch, call

from Crypto.Cipher import AES as _AES

# --- modules under test ---
from lorawan.crypto import (
    aes128_decrypt,
    aes128_encrypt,
    compute_mic,
    derive_app_skey,
    derive_nwk_skey,
    encrypt_payload,
    verify_mic,
)
from lorawan.messages import (
    MHDR_JOIN_REQUEST,
    MHDR_JOIN_ACCEPT,
    MHDR_UNCONF_DATA_UP,
    build_join_request,
    build_uplink_frame,
    parse_join_accept,
)
from lorawan.otaa import JoinError, OTAASession
from uart.driver import UartDriver, UartDriverError


# ─────────────────────────────────────────────
# Helpers
# ─────────────────────────────────────────────

def _make_join_accept_frame(
    app_key: bytes,
    app_nonce: bytes,
    net_id: bytes,
    dev_addr: bytes,
    dl_settings: int = 0,
    rx_delay: int = 1,
    cf_list: bytes = None,
) -> bytes:
    """Build a syntactically correct, MIC-verified JoinAccept PHY frame."""
    mhdr = bytes([MHDR_JOIN_ACCEPT])
    body = app_nonce + net_id + dev_addr + bytes([dl_settings, rx_delay])
    if cf_list:
        body += cf_list
    mic = compute_mic(app_key, mhdr + body)
    plaintext = body + mic
    # NS encrypts by applying AES-ECB decrypt (LoRaWAN 1.0 §6.2.5)
    cipher = _AES.new(app_key, _AES.MODE_ECB)  # noqa: S413 – protocol-mandated ECB
    ciphertext = b"".join(
        cipher.decrypt(plaintext[i : i + 16]) for i in range(0, len(plaintext), 16)
    )
    return mhdr + ciphertext


# ─────────────────────────────────────────────
# Crypto tests
# ─────────────────────────────────────────────

class TestMIC(unittest.TestCase):
    def test_mic_length(self):
        mic = compute_mic(bytes(16), b"test")
        self.assertEqual(len(mic), 4)

    def test_mic_verify_ok(self):
        key = bytes(range(16))
        msg = b"hello lorawan"
        mic = compute_mic(key, msg)
        self.assertTrue(verify_mic(key, msg, mic))

    def test_mic_verify_fail_wrong_key(self):
        msg = b"hello"
        mic = compute_mic(bytes(16), msg)
        self.assertFalse(verify_mic(bytes([1] * 16), msg, mic))

    def test_mic_verify_fail_tampered_msg(self):
        key = bytes(16)
        mic = compute_mic(key, b"original")
        self.assertFalse(verify_mic(key, b"tampered", mic))


class TestAES(unittest.TestCase):
    def test_encrypt_decrypt_roundtrip(self):
        key   = bytes(range(16))
        block = bytes(range(16, 32))
        ct = aes128_encrypt(key, block)
        pt = aes128_decrypt(key, ct)
        self.assertEqual(pt, block)

    def test_known_aes_vector(self):
        # NIST FIPS-197 Appendix B key / plaintext / ciphertext
        key       = bytes.fromhex("2b7e151628aed2a6abf7158809cf4f3c")
        plaintext = bytes.fromhex("3243f6a8885a308d313198a2e0370734")
        expected  = bytes.fromhex("3925841d02dc09fbdc118597196a0b32")
        self.assertEqual(aes128_encrypt(key, plaintext), expected)


class TestKeyDerivation(unittest.TestCase):
    def _derive(self, constant: int, app_key, app_nonce, net_id, dev_nonce):
        buf = bytes([constant]) + app_nonce + net_id + dev_nonce
        buf = buf + b"\x00" * (16 - len(buf))
        return aes128_encrypt(app_key, buf)

    def test_nwk_skey(self):
        app_key   = bytes(16)
        app_nonce = bytes(3)
        net_id    = bytes(3)
        dev_nonce = bytes(2)
        expected = self._derive(0x01, app_key, app_nonce, net_id, dev_nonce)
        self.assertEqual(derive_nwk_skey(app_key, app_nonce, net_id, dev_nonce), expected)

    def test_app_skey(self):
        app_key   = bytes(16)
        app_nonce = bytes(3)
        net_id    = bytes(3)
        dev_nonce = bytes(2)
        expected = self._derive(0x02, app_key, app_nonce, net_id, dev_nonce)
        self.assertEqual(derive_app_skey(app_key, app_nonce, net_id, dev_nonce), expected)

    def test_nwk_and_app_skey_differ(self):
        app_key   = bytes(16)
        app_nonce = bytes(3)
        net_id    = bytes(3)
        dev_nonce = bytes(2)
        self.assertNotEqual(
            derive_nwk_skey(app_key, app_nonce, net_id, dev_nonce),
            derive_app_skey(app_key, app_nonce, net_id, dev_nonce),
        )


class TestPayloadEncryption(unittest.TestCase):
    def test_symmetric_roundtrip(self):
        key      = bytes(range(16))
        dev_addr = b"\x01\x02\x03\x04"
        pt = b"test payload 123"
        ct = encrypt_payload(key, dev_addr, uplink=True,  fcnt=0, payload=pt)
        pt2 = encrypt_payload(key, dev_addr, uplink=True, fcnt=0, payload=ct)
        self.assertEqual(pt2, pt)

    def test_uplink_downlink_differ(self):
        key      = bytes(range(16))
        dev_addr = b"\x01\x02\x03\x04"
        pt = b"abc"
        ct_up   = encrypt_payload(key, dev_addr, uplink=True,  fcnt=1, payload=pt)
        ct_down = encrypt_payload(key, dev_addr, uplink=False, fcnt=1, payload=pt)
        self.assertNotEqual(ct_up, ct_down)

    def test_different_fcnt_differ(self):
        key      = bytes(range(16))
        dev_addr = b"\x01\x02\x03\x04"
        pt = b"abc"
        self.assertNotEqual(
            encrypt_payload(key, dev_addr, uplink=True, fcnt=0, payload=pt),
            encrypt_payload(key, dev_addr, uplink=True, fcnt=1, payload=pt),
        )


# ─────────────────────────────────────────────
# Message tests
# ─────────────────────────────────────────────

class TestJoinRequest(unittest.TestCase):
    def setUp(self):
        self.app_key   = bytes(16)
        self.join_eui  = bytes.fromhex("0102030405060708")
        self.dev_eui   = bytes.fromhex("0807060504030201")
        self.dev_nonce = bytes.fromhex("abcd")

    def test_length(self):
        jr = build_join_request(self.join_eui, self.dev_eui, self.dev_nonce, self.app_key)
        self.assertEqual(len(jr), 23)

    def test_mhdr(self):
        jr = build_join_request(self.join_eui, self.dev_eui, self.dev_nonce, self.app_key)
        self.assertEqual(jr[0], MHDR_JOIN_REQUEST)

    def test_euis_are_reversed(self):
        jr = build_join_request(self.join_eui, self.dev_eui, self.dev_nonce, self.app_key)
        # JoinEUI on wire = reversed big-endian input
        self.assertEqual(jr[1:9], bytes(reversed(self.join_eui)))
        # DevEUI on wire = reversed big-endian input
        self.assertEqual(jr[9:17], bytes(reversed(self.dev_eui)))

    def test_mic_valid(self):
        jr = build_join_request(self.join_eui, self.dev_eui, self.dev_nonce, self.app_key)
        self.assertTrue(verify_mic(self.app_key, jr[:-4], jr[-4:]))

    def test_dev_nonce_present(self):
        jr = build_join_request(self.join_eui, self.dev_eui, self.dev_nonce, self.app_key)
        self.assertEqual(jr[17:19], self.dev_nonce)


class TestJoinAccept(unittest.TestCase):
    def setUp(self):
        self.app_key   = bytes(16)
        self.app_nonce = bytes.fromhex("aabbcc")
        self.net_id    = bytes.fromhex("112233")
        self.dev_addr  = bytes.fromhex("01020304")
        self.dev_nonce = bytes.fromhex("1234")

    def _make_frame(self, cf_list=None):
        return _make_join_accept_frame(
            self.app_key,
            self.app_nonce,
            self.net_id,
            self.dev_addr,
            cf_list=cf_list,
        )

    def test_parse_ok(self):
        frame = self._make_frame()
        ja = parse_join_accept(frame, self.app_key, self.dev_nonce)
        self.assertIsNotNone(ja)
        self.assertEqual(ja.app_nonce, self.app_nonce)
        self.assertEqual(ja.net_id,    self.net_id)
        self.assertEqual(ja.dev_addr,  self.dev_addr)

    def test_parse_with_cf_list(self):
        cf_list = bytes(range(16))
        frame = self._make_frame(cf_list=cf_list)
        ja = parse_join_accept(frame, self.app_key, self.dev_nonce)
        self.assertIsNotNone(ja)
        self.assertEqual(ja.cf_list, cf_list)

    def test_wrong_key_returns_none(self):
        frame = self._make_frame()
        ja = parse_join_accept(frame, bytes([1] * 16), self.dev_nonce)
        self.assertIsNone(ja)

    def test_tampered_frame_returns_none(self):
        frame = bytearray(self._make_frame())
        frame[5] ^= 0xFF  # flip a byte inside the ciphertext
        ja = parse_join_accept(bytes(frame), self.app_key, self.dev_nonce)
        self.assertIsNone(ja)

    def test_wrong_length_returns_none(self):
        self.assertIsNone(parse_join_accept(bytes(10), self.app_key, self.dev_nonce))

    def test_session_keys_derived(self):
        frame = self._make_frame()
        ja = parse_join_accept(frame, self.app_key, self.dev_nonce)
        self.assertEqual(len(ja.nwk_skey), 16)
        self.assertEqual(len(ja.app_skey), 16)
        self.assertNotEqual(ja.nwk_skey, ja.app_skey)


class TestUplinkFrame(unittest.TestCase):
    def setUp(self):
        self.dev_addr  = bytes.fromhex("01020304")
        self.nwk_skey  = bytes(range(16))
        self.app_skey  = bytes(range(16, 32))
        self.payload   = b"hello"

    def test_mhdr_unconfirmed(self):
        frame = build_uplink_frame(
            self.dev_addr, self.nwk_skey, self.app_skey, fcnt_up=0, fport=1,
            payload=self.payload, confirmed=False,
        )
        self.assertEqual(frame[0], MHDR_UNCONF_DATA_UP)

    def test_mhdr_confirmed(self):
        from lorawan.messages import MTYPE_CONF_DATA_UP, MAJOR_LORAWAN_R1
        frame = build_uplink_frame(
            self.dev_addr, self.nwk_skey, self.app_skey, fcnt_up=0, fport=1,
            payload=self.payload, confirmed=True,
        )
        self.assertEqual(frame[0], (MTYPE_CONF_DATA_UP << 5) | MAJOR_LORAWAN_R1)

    def test_dev_addr_in_frame(self):
        frame = build_uplink_frame(
            self.dev_addr, self.nwk_skey, self.app_skey, fcnt_up=0, fport=1,
            payload=self.payload,
        )
        # DevAddr is at bytes 1..4 (after MHDR)
        self.assertEqual(frame[1:5], self.dev_addr)

    def test_fcnt_in_frame(self):
        fcnt = 0x00AB
        frame = build_uplink_frame(
            self.dev_addr, self.nwk_skey, self.app_skey, fcnt_up=fcnt, fport=1,
            payload=self.payload,
        )
        fcnt_wire = struct.unpack("<H", frame[6:8])[0]
        self.assertEqual(fcnt_wire, fcnt)

    def test_invalid_fport_raises(self):
        with self.assertRaises(ValueError):
            build_uplink_frame(
                self.dev_addr, self.nwk_skey, self.app_skey, fcnt_up=0, fport=0,
                payload=b"x",
            )
        with self.assertRaises(ValueError):
            build_uplink_frame(
                self.dev_addr, self.nwk_skey, self.app_skey, fcnt_up=0, fport=224,
                payload=b"x",
            )


# ─────────────────────────────────────────────
# OTAA session tests
# ─────────────────────────────────────────────

class TestOTAASession(unittest.TestCase):
    def setUp(self):
        self.app_key   = bytes(16)
        self.join_eui  = bytes(8)
        self.dev_eui   = bytes(8)
        self.mock_uart = MagicMock()

    def _make_session(self, max_attempts=3):
        return OTAASession(
            join_eui=self.join_eui,
            dev_eui=self.dev_eui,
            app_key=self.app_key,
            uart=self.mock_uart,
            max_attempts=max_attempts,
        )

    def _make_valid_accept_frame(self) -> bytes:
        return _make_join_accept_frame(
            app_key=self.app_key,
            app_nonce=bytes.fromhex("aabbcc"),
            net_id=bytes.fromhex("112233"),
            dev_addr=bytes.fromhex("deadbeef"),
        )

    @patch("lorawan.otaa.os.urandom", return_value=b"\x12\x34")
    @patch("lorawan.otaa.time.sleep")
    def test_join_success_rx1(self, mock_sleep, mock_urandom):
        """Session joins successfully when JoinAccept arrives in RX1."""
        accept_frame = self._make_valid_accept_frame()
        self.mock_uart.receive.return_value = accept_frame

        session = self._make_session()
        result = session.join()

        self.assertTrue(result)
        self.assertTrue(session.joined)
        self.assertEqual(session.dev_addr, bytes.fromhex("deadbeef"))
        self.assertEqual(session.fcnt_up,  0)
        self.assertEqual(session.fcnt_down, 0)
        self.assertEqual(len(session.nwk_skey), 16)
        self.assertEqual(len(session.app_skey), 16)

    @patch("lorawan.otaa.os.urandom", return_value=b"\xab\xcd")
    @patch("lorawan.otaa.time.sleep")
    def test_join_success_rx2(self, mock_sleep, mock_urandom):
        """Session joins successfully when JoinAccept arrives only in RX2."""
        accept_frame = self._make_valid_accept_frame()
        # RX1 returns None, RX2 returns the accept
        self.mock_uart.receive.side_effect = [None, accept_frame]

        session = self._make_session()
        result = session.join()

        self.assertTrue(result)
        self.assertTrue(session.joined)

    @patch("lorawan.otaa.os.urandom", return_value=b"\x00\x00")
    @patch("lorawan.otaa.time.sleep")
    def test_join_fails_after_max_attempts(self, mock_sleep, mock_urandom):
        """JoinError is raised after max_attempts with no valid JoinAccept."""
        self.mock_uart.receive.return_value = None

        session = self._make_session(max_attempts=2)
        with self.assertRaises(JoinError):
            session.join()

    @patch("lorawan.otaa.os.urandom", return_value=b"\x00\x00")
    @patch("lorawan.otaa.time.sleep")
    def test_join_retries_on_uart_error(self, mock_sleep, mock_urandom):
        """Transmit failure causes a retry rather than an immediate crash."""
        accept_frame = self._make_valid_accept_frame()
        # First transmit raises, second succeeds; receive always returns accept
        self.mock_uart.transmit.side_effect = [UartDriverError("timeout"), None]
        self.mock_uart.receive.return_value = accept_frame

        session = self._make_session(max_attempts=3)
        result = session.join()
        self.assertTrue(result)

    def test_invalid_credentials_raise_on_init(self):
        with self.assertRaises(ValueError):
            OTAASession(
                join_eui=bytes(4),   # too short
                dev_eui=bytes(8),
                app_key=bytes(16),
                uart=self.mock_uart,
            )
        with self.assertRaises(ValueError):
            OTAASession(
                join_eui=bytes(8),
                dev_eui=bytes(8),
                app_key=bytes(8),    # too short
                uart=self.mock_uart,
            )

    def test_not_joined_initially(self):
        session = self._make_session()
        self.assertFalse(session.joined)
        self.assertIsNone(session.dev_addr)


# ─────────────────────────────────────────────
# UART driver framing tests (no serial port)
# ─────────────────────────────────────────────

class TestUartDriverFraming(unittest.TestCase):
    def test_frame_structure(self):
        payload = b"hello lorawan"
        frame = UartDriver._frame(payload)
        length_header = struct.pack(">H", len(payload))
        self.assertEqual(frame[:2], length_header)
        self.assertEqual(frame[2:], payload)

    def test_frame_roundtrip(self):
        payload = bytes(range(20))
        frame = UartDriver._frame(payload)
        length, = struct.unpack(">H", frame[:2])
        self.assertEqual(length, len(payload))
        self.assertEqual(frame[2 : 2 + length], payload)

    @patch("uart.driver.serial.Serial")
    def test_transmit_validates_empty_payload(self, mock_serial_cls):
        driver = UartDriver.__new__(UartDriver)
        driver._serial = MagicMock()
        with self.assertRaises(ValueError):
            driver.transmit(b"")

    @patch("uart.driver.serial.Serial")
    def test_transmit_validates_oversized_payload(self, mock_serial_cls):
        driver = UartDriver.__new__(UartDriver)
        driver._serial = MagicMock()
        with self.assertRaises(ValueError):
            driver.transmit(bytes(257))

    @patch("uart.driver.serial.Serial")
    def test_transmit_sends_framed_data(self, mock_serial_cls):
        driver = UartDriver.__new__(UartDriver)
        driver._serial = MagicMock()
        payload = b"test"
        driver.transmit(payload)
        expected_frame = UartDriver._frame(payload)
        driver._serial.write.assert_called_once_with(expected_frame)
        driver._serial.flush.assert_called_once()

    @patch("uart.driver.serial.Serial")
    def test_open_failure_raises_uart_error(self, mock_serial_cls):
        import serial
        mock_serial_cls.side_effect = serial.SerialException("port not found")
        with self.assertRaises(UartDriverError):
            UartDriver("/dev/fake", baudrate=9600)


if __name__ == "__main__":
    unittest.main(verbosity=2)
