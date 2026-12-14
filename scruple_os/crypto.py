"""Cryptographic, Bech32/Bech32m, and Nostr event helpers for ScrupleOS."""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any

RIG_ID_RE = re.compile(r"^[a-zA-Z0-9._-]{1,48}$")


def validate_rig_id(rig_id: str) -> str:
    """Validate rig_id to prevent path traversal or invalid log filenames."""
    clean = rig_id.strip()
    if not RIG_ID_RE.match(clean) or clean in (".", ".."):
        raise ValueError(
            f"Invalid rig_id {rig_id!r}: must match ^[a-zA-Z0-9._-]{{1,48}}$"
        )
    return clean

_BECH32_CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l"
_BECH32_REV = {ch: idx for idx, ch in enumerate(_BECH32_CHARSET)}
_BECH32_CONST = 1
_BECH32M_CONST = 0x2BC830A3
_BECH32_GEN = (0x3B6A57B2, 0x26508E6D, 0x1EA119FA, 0x3D4233DD, 0x2A1462B3)

# secp256k1 domain parameters for pure-Python BIP-340 Schnorr fallback.
_SECP_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_SECP_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_SECP_GX = 0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798
_SECP_GY = 0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8
_SECP_G = (_SECP_GX, _SECP_GY)


def _bech32_polymod(values: list[int]) -> int:
    chk = 1
    for v in values:
        b = chk >> 25
        chk = ((chk & 0x1FFFFFF) << 5) ^ v
        for i in range(5):
            if (b >> i) & 1:
                chk ^= _BECH32_GEN[i]
    return chk


def _bech32_hrp_expand(hrp: str) -> list[int]:
    return [ord(x) >> 5 for x in hrp] + [0] + [ord(x) & 31 for x in hrp]


def _convertbits(
    data: list[int], frombits: int, tobits: int, pad: bool = True
) -> list[int] | None:
    acc = 0
    bits = 0
    ret: list[int] = []
    maxv = (1 << tobits) - 1
    max_acc = (1 << (frombits + tobits - 1)) - 1
    for value in data:
        if value < 0 or (value >> frombits):
            return None
        acc = ((acc << frombits) | value) & max_acc
        bits += frombits
        while bits >= tobits:
            bits -= tobits
            ret.append((acc >> bits) & maxv)
    if pad:
        if bits:
            ret.append((acc << (tobits - bits)) & maxv)
    elif bits >= frombits or ((acc << (tobits - bits)) & maxv):
        return None
    return ret


def bech32_decode(value: str, max_len: int = 90) -> tuple[str, list[int], str]:
    """Decode a Bech32 or Bech32m string into (hrp, data_5bit, spec)."""
    s = value.strip()
    if not s or len(s) > max_len:
        raise ValueError("invalid bech32 length")
    if any(ord(c) < 33 or ord(c) > 126 for c in s):
        raise ValueError("invalid ASCII character in bech32 string")
    if s.lower() != s and s.upper() != s:
        raise ValueError("mixed case in bech32 string")
    s = s.lower()
    pos = s.rfind("1")
    if pos < 1 or pos + 7 > len(s):
        raise ValueError("missing or invalid bech32 separator")
    hrp = s[:pos]
    data_part = s[pos + 1 :]
    try:
        values = [_BECH32_REV[c] for c in data_part]
    except KeyError as exc:
        raise ValueError("invalid bech32 character") from exc
    chk = _bech32_polymod(_bech32_hrp_expand(hrp) + values)
    if chk == _BECH32_CONST:
        spec = "bech32"
    elif chk == _BECH32M_CONST:
        spec = "bech32m"
    else:
        raise ValueError("invalid bech32 checksum")
    return hrp, values[:-6], spec


def bech32_encode(hrp: str, data: list[int], spec: str = "bech32m") -> str:
    """Encode (hrp, 5-bit data) as Bech32 or Bech32m."""
    const = _BECH32M_CONST if spec == "bech32m" else _BECH32_CONST
    combined = data + [0] * 6
    mod = _bech32_polymod(_bech32_hrp_expand(hrp) + combined) ^ const
    checksum = [(mod >> (5 * (5 - i))) & 31 for i in range(6)]
    return hrp + "1" + "".join(_BECH32_CHARSET[d] for d in (data + checksum))


def is_hex_64(value: str) -> bool:
    """Return True if value is a 64-character hexadecimal string."""
    s = value.strip().lower()
    return len(s) == 64 and all(c in "0123456789abcdef" for c in s)


def npub_to_hex(value: str) -> str:
    """Decode an npub1... Bech32 public key or 64-char hex pubkey. Rejects nsec1."""
    s = value.strip().lower()
    if s.startswith("nsec1"):
        raise ValueError("private keys (nsec) are never allowed in allowlists")
    if is_hex_64(s):
        return s
    if not s.startswith("npub1"):
        raise ValueError(f"expected npub1... or 64-char hex pubkey, got {value[:16]!r}")
    hrp, data5, spec = bech32_decode(s, max_len=90)
    if hrp != "npub" or spec != "bech32":
        raise ValueError("invalid npub encoding")
    raw = _convertbits(data5, 5, 8, pad=False)
    if raw is None or len(raw) != 32:
        raise ValueError("npub payload must be 32 bytes")
    return bytes(raw).hex()


def parse_scruple_address(addr: str) -> tuple[str, int, str]:
    """Validate a Scruple address (Bech32m xsl1/txsl1/dxsl1 or legacy xsl1:/xsl2:).

    Returns (network_label, version, addr_hash_hex).
    """
    s = addr.strip()
    if ":" in s:
        prefix, _, hex_part = s.partition(":")
        prefix_l = prefix.lower()
        if prefix_l not in ("xsl1", "xsl2"):
            raise ValueError("legacy Scruple address must start with xsl1: or xsl2:")
        if not is_hex_64(hex_part):
            raise ValueError("legacy Scruple address hash must be 64 hex chars")
        return "legacy", int(prefix_l[3:]), hex_part.lower()

    hrp, data5, spec = bech32_decode(s, max_len=90)
    net_map = {"xsl": "mainnet", "txsl": "testnet", "dxsl": "devnet"}
    if hrp not in net_map or spec != "bech32m":
        raise ValueError("invalid Scruple Bech32m address prefix or checksum")
    if not data5:
        raise ValueError("empty Bech32m address payload")
    version = data5[0]
    if version not in (1, 2):
        raise ValueError(f"unsupported Scruple address version {version}")
    raw = _convertbits(data5[1:], 5, 8, pad=False)
    if raw is None or len(raw) != 32:
        raise ValueError("Scruple Bech32m address hash must be 32 bytes")
    return net_map[hrp], version, bytes(raw).hex()


def is_valid_scruple_address(addr: str) -> bool:
    """Return True if addr is a valid Scruple Bech32m or legacy hex address."""
    try:
        parse_scruple_address(addr)
        return True
    except ValueError:
        return False


def mask_address(addr: str) -> str:
    """Mask a Scruple address for public VPS display while retaining recognizability."""
    s = addr.strip()
    if ":" in s:
        prefix, _, hex_part = s.partition(":")
        if len(hex_part) >= 8:
            return f"{prefix}:{hex_part[:4]}...{hex_part[-4:]}"
        return s
    if len(s) > 16:
        return f"{s[:9]}...{s[-4:]}"
    return s


def nostr_event_id(event: dict[str, Any]) -> str:
    """Compute canonical NIP-01 SHA-256 event ID hex."""
    serialized = json.dumps(
        [
            0,
            event.get("pubkey", ""),
            event.get("created_at", 0),
            event.get("kind", 0),
            event.get("tags", []),
            event.get("content", ""),
        ],
        separators=(",", ":"),
        ensure_ascii=False,
    )
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest()


def _tagged_hash(tag: str, msg: bytes) -> bytes:
    tag_hash = hashlib.sha256(tag.encode("utf-8")).digest()
    return hashlib.sha256(tag_hash + tag_hash + msg).digest()


def _point_add(
    p1: tuple[int, int] | None, p2: tuple[int, int] | None
) -> tuple[int, int] | None:
    if p1 is None:
        return p2
    if p2 is None:
        return p1
    x1, y1 = p1
    x2, y2 = p2
    if x1 == x2 and y1 != y2:
        return None
    if x1 == x2:
        lam = (3 * x1 * x1 * pow(2 * y1, _SECP_P - 2, _SECP_P)) % _SECP_P
    else:
        lam = ((y2 - y1) * pow(x2 - x1, _SECP_P - 2, _SECP_P)) % _SECP_P
    x3 = (lam * lam - x1 - x2) % _SECP_P
    y3 = (lam * (x1 - x3) - y1) % _SECP_P
    return (x3, y3)


def _point_mul(k: int, point: tuple[int, int] | None) -> tuple[int, int] | None:
    res: tuple[int, int] | None = None
    addend = point
    while k > 0:
        if k & 1:
            res = _point_add(res, addend)
        addend = _point_add(addend, addend)
        k >>= 1
    return res


def _lift_x(x: int) -> tuple[int, int] | None:
    if x >= _SECP_P:
        return None
    y_sq = (pow(x, 3, _SECP_P) + 7) % _SECP_P
    y = pow(y_sq, (_SECP_P + 1) // 4, _SECP_P)
    if (y * y) % _SECP_P != y_sq:
        return None
    return (x, y if y % 2 == 0 else _SECP_P - y)


def _verify_schnorr_pure_python(
    pubkey_bytes: bytes, msg32: bytes, sig_bytes: bytes
) -> bool:
    p_x = int.from_bytes(pubkey_bytes, "big")
    pt_p = _lift_x(p_x)
    if pt_p is None:
        return False
    r = int.from_bytes(sig_bytes[:32], "big")
    s = int.from_bytes(sig_bytes[32:], "big")
    if r >= _SECP_P or s >= _SECP_N:
        return False
    e_bytes = _tagged_hash(
        "BIP0340/challenge", sig_bytes[:32] + pubkey_bytes + msg32
    )
    e = int.from_bytes(e_bytes, "big") % _SECP_N
    neg_e = (_SECP_N - e) % _SECP_N
    pt_r = _point_add(_point_mul(s, _SECP_G), _point_mul(neg_e, pt_p))
    if pt_r is None or (pt_r[1] & 1) != 0 or pt_r[0] != r:
        return False
    return True


def _get_coincurve_xonly():
    try:
        from coincurve import PublicKeyXOnly  # type: ignore

        return PublicKeyXOnly
    except ImportError:
        return None


def schnorr_backend() -> str:
    """Return active Schnorr verification backend ('coincurve' or 'pure-python')."""
    return "coincurve" if _get_coincurve_xonly() is not None else "pure-python"


def verify_schnorr(pubkey_hex: str, msg32: bytes, sig_hex: str) -> bool:
    """Verify a BIP-340 Schnorr signature over a 32-byte message hash."""
    if not is_hex_64(pubkey_hex) or len(msg32) != 32:
        return False
    sig_clean = sig_hex.strip().lower()
    if len(sig_clean) != 128 or not all(
        c in "0123456789abcdef" for c in sig_clean
    ):
        return False
    try:
        pub_bytes = bytes.fromhex(pubkey_hex.strip())
        sig_bytes = bytes.fromhex(sig_clean)
    except ValueError:
        return False

    pk_xonly_cls = _get_coincurve_xonly()
    if pk_xonly_cls is not None:
        try:
            pk = pk_xonly_cls(pub_bytes)
            return bool(pk.verify(sig_bytes, msg32))
        except Exception:
            return False

    return _verify_schnorr_pure_python(pub_bytes, msg32, sig_bytes)
