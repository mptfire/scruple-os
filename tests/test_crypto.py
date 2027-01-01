"""Tests for Bech32/Bech32m, Scruple addresses, and BIP-340 Schnorr verification."""

from __future__ import annotations

import pytest

from scruple_os.crypto import (
    bech32_encode,
    is_valid_scruple_address,
    mask_address,
    nostr_event_id,
    npub_to_hex,
    parse_scruple_address,
    verify_schnorr,
)

# Official BIP-340 test vectors (index 0, 1, 2)
BIP340_VECTORS = [
    (
        "F9308A019258C31049344F85F89D5229B531C845836F99B08601F113BCE036F9",
        "0000000000000000000000000000000000000000000000000000000000000000",
        "E907831F80848D1069A5371B402410364BDF1C5F8307B0084C55F1CE2DCA821525F66A4A85EA8B71E482A74F382D2CE5EBEEE8FDB2172F477DF4900D310536C0",
        True,
    ),
    (
        "DFF1D77F2A671C5F36183726DB2341BE58FEAE1DA2DECED843240F7B502BA659",
        "243F6A8885A308D313198A2E03707344A4093822299F31D0082EFA98EC4E6C89",
        "6896BD60EEAE296DB48A229FF71DFE071BDE413E6D43F917DC8DCF8C78DE33418906D11AC976ABCCB20B091292BFF4EA897EFCB639EA871CFA95F6DE339E4B0A",
        True,
    ),
    (
        "DD308AFEC5777E13121FA72B9CC1B7CC0139715309B086C960E18FD969774EB8",
        "7E2D58D8B3BCDF1ABADEC7829054F90DDA9805AAB56C77333024B9D0A508B75C",
        "5831AAEED7B44BB74E5EAB94F9D4294449BAF2F77832577887BB209E07E73D42B0B31D344C69823C79D0453F11234A2AD86E21B7978C6133AD544D23C66E0E8D",
        False,
    ),
]


@pytest.mark.parametrize("pubkey,msg_hex,sig_hex,expected", BIP340_VECTORS)
def test_bip340_official_vectors(
    pubkey: str, msg_hex: str, sig_hex: str, expected: bool
) -> None:
    assert verify_schnorr(pubkey, bytes.fromhex(msg_hex), sig_hex) is expected


def test_verify_schnorr_rejects_malformed_and_mutated() -> None:
    pk, msg_hex, sig_hex, _ = BIP340_VECTORS[0]
    msg = bytes.fromhex(msg_hex)
    bad_sig = ("0" if sig_hex[0] != "0" else "1") + sig_hex[1:]
    assert verify_schnorr(pk, msg, bad_sig) is False
    assert verify_schnorr(pk, b"\x01" * 32, sig_hex) is False
    assert verify_schnorr("abcd", msg, sig_hex) is False
    assert verify_schnorr(pk, b"short", sig_hex) is False
    assert verify_schnorr(pk, msg, "deadbeef") is False


def test_npub_decode_and_rejects_nsec() -> None:
    # Official BIP-340 spec test vector #0 (public)
    npub = "npub1lycg5qvjtrp3qjf5f7zl382j9x6nrjz9sdhenvyxq8c3808qxmus6gq266"
    assert (
        npub_to_hex(npub)
        == "f9308a019258c31049344f85f89d5229b531c845836f99b08601f113bce036f9"
    )
    with pytest.raises(ValueError, match="nsec"):
        npub_to_hex("nsec1vl029mgpspedva04g90vltkh6fvh240zqtv9k0t9af8935ke9laqsnlfe5")
    with pytest.raises(ValueError, match="checksum"):
        npub_to_hex(npub[:-1] + ("a" if npub[-1] != "a" else "c"))


def test_scruple_address_validation_and_masking() -> None:
    legacy = "xsl1:" + ("ab" * 32)
    net, ver, h = parse_scruple_address(legacy)
    assert net == "legacy"
    assert ver == 1
    assert h.startswith("abababab")
    assert mask_address(legacy) == "xsl1:abab...abab"
    assert is_valid_scruple_address(legacy) is True

    # Construct valid Bech32m mainnet address (version 1 + 32-byte hash)
    raw = bytes.fromhex(h)
    acc = 0
    bits = 0
    five = [1]
    for b in raw:
        acc = (acc << 8) | b
        bits += 8
        while bits >= 5:
            bits -= 5
            five.append((acc >> bits) & 31)
    if bits:
        five.append((acc << (5 - bits)) & 31)
    bech_addr = bech32_encode("xsl", five, spec="bech32m")
    net2, ver2, h2 = parse_scruple_address(bech_addr)
    assert net2 == "mainnet"
    assert ver2 == 1
    assert h2 == h
    assert is_valid_scruple_address(bech_addr[:-1] + ("q" if bech_addr[-1] != "q" else "p")) is False


def test_nostr_event_id_deterministic() -> None:
    ev = {
        "pubkey": "1408bad049bf78a527876075afff223c3521bbfef618c9c735a533cf497df2ca",
        "created_at": 1700000000,
        "kind": 27235,
        "tags": [["u", "https://example.com/login"], ["method", "POST"]],
        "content": "",
    }
    id1 = nostr_event_id(ev)
    id2 = nostr_event_id(dict(ev))
    assert len(id1) == 64
    assert id1 == id2
