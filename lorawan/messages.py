"""
lorawan/messages.py – LoRaWAN 1.0 message construction and parsing.

Covers:
  * JoinRequest  (MHDR + MACPayload + MIC)
  * JoinAccept   (parsing the decrypted payload)
  * Uplink data frame  (unconfirmed, for post-join data transfer)

All multi-byte integers follow LoRaWAN wire encoding (little-endian) unless
noted otherwise.

References: LoRaWAN 1.0.4 specification §4, §6.
"""

import struct
from dataclasses import dataclass
from typing import Optional

from lorawan.crypto import (
    aes128_decrypt,
    aes128_encrypt,
    compute_mic,
    derive_app_skey,
    derive_nwk_skey,
    encrypt_payload,
    verify_mic,
)

# ------------------------------------------------------------------ #
# LoRaWAN MHDR constants
# ------------------------------------------------------------------ #

MTYPE_JOIN_REQUEST = 0b000  # 0x00 after shift
MTYPE_JOIN_ACCEPT = 0b001
MTYPE_UNCONF_DATA_UP = 0b010
MTYPE_UNCONF_DATA_DOWN = 0b011
MTYPE_CONF_DATA_UP = 0b100
MTYPE_CONF_DATA_DOWN = 0b101

MAJOR_LORAWAN_R1 = 0b00  # LoRaWAN R1

# Full MHDR bytes
MHDR_JOIN_REQUEST = (MTYPE_JOIN_REQUEST << 5) | MAJOR_LORAWAN_R1   # 0x00
MHDR_JOIN_ACCEPT = (MTYPE_JOIN_ACCEPT << 5) | MAJOR_LORAWAN_R1    # 0x20
MHDR_UNCONF_DATA_UP = (MTYPE_UNCONF_DATA_UP << 5) | MAJOR_LORAWAN_R1  # 0x40


# ------------------------------------------------------------------ #
# JoinRequest
# ------------------------------------------------------------------ #

def build_join_request(
    join_eui: bytes,
    dev_eui: bytes,
    dev_nonce: bytes,
    app_key: bytes,
) -> bytes:
    """Build a LoRaWAN JoinRequest PHY frame.

    Structure (23 bytes total):
        MHDR (1) | AppEUI/JoinEUI (8, LE) | DevEUI (8, LE) | DevNonce (2, LE) | MIC (4)

    Args:
        join_eui:  8-byte JoinEUI (also called AppEUI) in *big-endian* order.
        dev_eui:   8-byte DevEUI in *big-endian* order.
        dev_nonce: 2-byte DevNonce (little-endian on the wire).
        app_key:   16-byte AppKey.

    Returns:
        23-byte JoinRequest PHY payload (ready to transmit).
    """
    # LoRaWAN transmits EUIs in little-endian order on the wire
    join_eui_le = bytes(reversed(join_eui))
    dev_eui_le = bytes(reversed(dev_eui))

    mhdr = bytes([MHDR_JOIN_REQUEST])
    mac_payload = join_eui_le + dev_eui_le + dev_nonce

    mic = compute_mic(app_key, mhdr + mac_payload)
    return mhdr + mac_payload + mic


# ------------------------------------------------------------------ #
# JoinAccept
# ------------------------------------------------------------------ #

@dataclass
class JoinAccept:
    """Parsed and verified JoinAccept payload."""

    app_nonce: bytes   # 3 bytes
    net_id: bytes      # 3 bytes
    dev_addr: bytes    # 4 bytes (little-endian, as received on wire)
    dl_settings: int   # 1 byte
    rx_delay: int      # 1 byte
    cf_list: Optional[bytes]  # 16 bytes if present, else None

    # Derived session keys
    nwk_skey: bytes    # 16 bytes
    app_skey: bytes    # 16 bytes


def parse_join_accept(
    raw: bytes,
    app_key: bytes,
    dev_nonce: bytes,
) -> Optional[JoinAccept]:
    """Decrypt and parse a raw JoinAccept PHY frame.

    The JoinAccept payload (everything after MHDR) is AES-128-ECB *decrypted*
    (i.e. AES encrypt is applied to the ciphertext to reveal the plaintext –
    this is the LoRaWAN convention).  The MIC is then verified.

    Args:
        raw:       Complete PHY frame including MHDR (13 or 29 bytes total).
        app_key:   16-byte AppKey.
        dev_nonce: 2-byte DevNonce that was used in the corresponding
                   JoinRequest (needed for session-key derivation).

    Returns:
        A :class:`JoinAccept` instance on success, or ``None`` if the frame
        length is wrong, MIC verification fails, or the MHDR is unexpected.
    """
    if len(raw) not in (17, 33):
        return None

    mhdr = raw[0]
    if (mhdr >> 5) != MTYPE_JOIN_ACCEPT:
        return None

    encrypted_payload = raw[1:]  # everything after MHDR

    # Decrypt: LoRaWAN uses AES-128-ECB *encrypt* on the ciphertext
    plaintext = _aes128_ecb_decrypt_lorawan(app_key, encrypted_payload)

    # Plaintext = AppNonce(3) + NetID(3) + DevAddr(4) + DLSettings(1)
    #             + RxDelay(1) [+ CFList(16)] + MIC(4)
    mic_received = plaintext[-4:]
    body = plaintext[:-4]

    # MIC is computed over MHDR + decrypted body (without MIC)
    if not verify_mic(app_key, bytes([mhdr]) + body, mic_received):
        return None

    app_nonce = body[0:3]
    net_id = body[3:6]
    dev_addr = body[6:10]
    dl_settings = body[10]
    rx_delay = body[11]
    cf_list = body[12:28] if len(body) == 28 else None

    nwk_skey = derive_nwk_skey(app_key, app_nonce, net_id, dev_nonce)
    app_skey = derive_app_skey(app_key, app_nonce, net_id, dev_nonce)

    return JoinAccept(
        app_nonce=app_nonce,
        net_id=net_id,
        dev_addr=dev_addr,
        dl_settings=dl_settings,
        rx_delay=rx_delay,
        cf_list=cf_list,
        nwk_skey=nwk_skey,
        app_skey=app_skey,
    )


def _aes128_ecb_decrypt_lorawan(key: bytes, ciphertext: bytes) -> bytes:
    """Decrypt a JoinAccept payload per the LoRaWAN convention.

    Per LoRaWAN 1.0 §6.2.5 the Network Server *encrypts* the JoinAccept by
    applying ``aes128_decrypt(AppKey, plaintext)``.  The device therefore
    recovers the plaintext by applying ``aes128_encrypt(AppKey, ciphertext)``.
    """
    result = bytearray()
    for i in range(0, len(ciphertext), 16):
        block = ciphertext[i : i + 16]
        # Pad last block if necessary (should not happen for valid frames)
        if len(block) < 16:
            block = block + b"\x00" * (16 - len(block))
        result.extend(aes128_encrypt(key, block))
    return bytes(result)


# ------------------------------------------------------------------ #
# Uplink data frame (post-join)
# ------------------------------------------------------------------ #

def build_uplink_frame(
    dev_addr: bytes,
    nwk_skey: bytes,
    app_skey: bytes,
    fcnt_up: int,
    fport: int,
    payload: bytes,
    confirmed: bool = False,
) -> bytes:
    """Build an unconfirmed (or confirmed) uplink data frame.

    Args:
        dev_addr:  4-byte DevAddr (little-endian, as received in JoinAccept).
        nwk_skey:  16-byte Network Session Key.
        app_skey:  16-byte Application Session Key.
        fcnt_up:   16-bit uplink frame counter.
        fport:     FPort (1–223 for application payload).
        payload:   Plaintext application payload (may be empty for MAC-only).
        confirmed: If ``True``, use Confirmed Data Up (MType 0b100).

    Returns:
        Complete PHY uplink frame bytes.
    """
    if fport == 0:
        raise ValueError("FPort 0 is reserved for MAC commands; use fport 1–223")
    if not 1 <= fport <= 223:
        raise ValueError(f"fport must be 1–223, got {fport}")

    mtype = MTYPE_CONF_DATA_UP if confirmed else MTYPE_UNCONF_DATA_UP
    mhdr = bytes([(mtype << 5) | MAJOR_LORAWAN_R1])

    # FHDR: DevAddr(4,LE) + FCtrl(1) + FCnt(2,LE) + FOpts(0)
    fctrl = 0x00  # ADR=0, RFU=0, ACK=0, FOptsLen=0
    fhdr = dev_addr + bytes([fctrl]) + struct.pack("<H", fcnt_up & 0xFFFF)

    # Encrypt payload with AppSKey (FPort != 0 ⇒ application payload)
    enc_payload = encrypt_payload(app_skey, dev_addr, uplink=True, fcnt=fcnt_up, payload=payload)

    mac_payload = fhdr + bytes([fport]) + enc_payload

    # MIC: aes128-cmac(NwkSKey, B0 || MHDR || FHDR || FPort || EncPayload)
    b0 = _build_b0(uplink=True, dev_addr=dev_addr, fcnt=fcnt_up, msg_len=1 + len(mac_payload))
    mic = compute_mic(nwk_skey, b0 + mhdr + mac_payload)

    return mhdr + mac_payload + mic


def _build_b0(uplink: bool, dev_addr: bytes, fcnt: int, msg_len: int) -> bytes:
    """Build the B0 block used in data frame MIC calculation."""
    direction = 0 if uplink else 1
    return (
        b"\x49"
        + b"\x00\x00\x00\x00"
        + struct.pack("B", direction)
        + dev_addr
        + struct.pack("<I", fcnt)
        + b"\x00"
        + struct.pack("B", msg_len)
    )
