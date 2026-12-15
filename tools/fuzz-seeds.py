#!/usr/bin/env python3
"""Create reproducible vector and boundary seeds for network fuzz targets."""

import pathlib
import re
import struct

ROOT = pathlib.Path(__file__).resolve().parents[1]


def seed(target, name, data):
    directory = ROOT / "fuzz/corpus" / target
    directory.mkdir(parents=True, exist_ok=True)
    (directory / name).write_bytes(data)


def main():
    message = bytes.fromhex("40017d34bb") + b"temperature"
    for target in ["codec", "endpoint", "proxy_uri", "oscore"]:
        seed(target, "get", message)
    seed(
        "endpoint",
        "send-budget-boundaries",
        bytes([0, 0, 124, 0, 1, 0, 125, 0, 1, 1, 255, 1]),
    )
    for flags in range(8):
        seed("endpoint", f"response-handoff-{flags}", bytes([flags, 0, 1, 3, 125]))
    seed("endpoint", "endpoint-roles", bytes([0, 1, 2, 3, 4, 5, 16, 17, 0, 4]))
    for flags in [0, 1, 2, 3, 4, 5, 8, 9, 16, 17, 64, 65, 66, 67, 72, 80, 127]:
        seed("endpoint", f"proxy-delivery-{flags}", bytes([flags]) + b"opaque")
    # API-1: sorted/repeated options, atomic refusals and shared wire capacity.
    seed("response_writer", "empty", bytes([0]))
    seed(
        "response_writer",
        "repeat-replace",
        bytes([8, 0, 7, 1, 255, 0, 1, 0, 0, 7, 1, 2, 1, 7, 1, 3]),
    )
    seed(
        "response_writer",
        "full-table",
        bytes([0]) + bytes([0, 1, 0]) * 17 + bytes([1, 1, 0]),
    )
    seed("response_writer", "dot-refusal", bytes([0, 0, 3, 1, 46, 0, 2, 2, 46, 46]))
    seed(
        "response_writer",
        "shared-capacity",
        bytes([8, 2, 0, 114]) + b"p" * 114 + bytes([0, 4, 1, 255]),
    )
    seed(
        "response_writer",
        "payload-refusal",
        bytes([8, 2, 0, 3]) + b"old" + bytes([2, 0, 116]) + b"x" * 116,
    )
    seed("response_writer", "delta-overflow", bytes([0, 0, 9, 0]))
    # OSC-6 regression: all-zero flags must be sent as an empty value.
    seed("oscore", "zero-flags", b"\x00")
    # RFC 8613 appendix C.4 request, with an unprotected Uri-Host option.
    seed(
        "oscore",
        "c4-request",
        bytes.fromhex("44015d1f00003974396c6f63616c686f737483747631"),
    )
    seed("proxy_uri", "uri", b"coap://[2001:db8::1]:5683/a%2fb?q=x%20y")
    # RFC 7252 section 5.10.1 regression: encoded dot segments are removed.
    seed("proxy_uri", "dot-segments", b"coap://h/a/%2E%2E/b/.%2e/%2E?q")
    seed(
        "link_format",
        "core",
        b'</sensor>;rt="temperature outdoor";ct="0 60";obs,</other>;title="a, b"',
    )
    # DSC-1 regression: bare values are ptokens, which allow "<" but not "\".
    seed("link_format", "ptoken", b"</x>;rt=<a>,</y>;rt=\\")
    source = (ROOT / "src/edhoc.rs").read_text()
    for name, value in re.findall(r'const (M[123]): &str = "([0-9a-f]+)";', source):
        seed("edhoc", name.lower(), bytes.fromhex(value))
    for name, value in re.findall(
        r'const PSK_(M[1234]): &str = "([0-9a-f]+)";', source
    ):
        seed("edhoc", "psk-" + name.lower(), bytes.fromhex(value))
    # draft-ietf-lake-edhoc-psk-11 B.3 key; kids straddle the compact-int boundaries.
    psk = bytes.fromhex("50930ff462a77a3540cf546325dea214")
    for kid in [b"", b"\x10", b"\x17", b"\x18", b"\x20", b"\x37", b"\x38", bytes(16)]:
        for key in [psk, psk + psk, psk[:15], psk + psk + b"\x00"]:
            seed(
                "edhoc",
                f"psk-kid{kid.hex() or '-empty'}-{len(key)}",
                bytes([len(kid), len(key)]) + kid + key + b"\x01",
            )
    # Flags: bit 1 sends ID_CRED_PSK by value; then EAD_3 (head, length) pairs at
    # Lakers' 64-byte item and TH_4 bounds, and a critical item.
    for name, flags in {
        "by-value": [2],
        "ead-item-64": [0, 1, 61],
        "ead-item-65": [0, 1, 62],
        "ead-total-65": [0, 1, 30, 2, 29],
        "ead-critical": [0, 0x81, 255],
        "ead-padding": [0, 0, 255, 0, 3],
    }.items():
        seed(
            "edhoc",
            f"psk-{name}",
            bytes([1, len(psk)]) + b"\x10" + psk + bytes(flags),
        )
    for role in ["i", "r"]:
        seed(
            "edhoc",
            f"credential-{role}",
            (ROOT / f"tests/fixtures/{role}.ccs").read_bytes(),
        )
    for name, value in {
        "m3-truncated-short": b"\x41",
        "m3-truncated-length": b"\x58",
        "m3-truncated-long": b"\x58\x18",
        "m3-trailing": b"\x40\x00",
        "m3-wide-length": b"\x59\x00\x18" + bytes(24),
    }.items():
        seed("edhoc", name, value)
    body = struct.pack("!IH", 8, 16) + b"a" * 16 + struct.pack("!IH", 16, 3) + b"end"
    seed("block1", "two-blocks", body)
    # RFC 7959: a three-block GET, an ETag change, a combined POST and a shrinking 4.13.
    block2 = lambda number, more: bytes([0, number, 0x20 | more << 3, 0, 0, 16])
    seed(
        "client_transfer",
        "download",
        bytes([0x1C, 0]) + block2(0, 1) + block2(1, 1) + block2(2, 0),
    )
    seed(
        "client_transfer",
        "changed-etag",
        bytes([0x1C, 0])
        + bytes([0, 0, 0x28, 0x81, 0, 16])
        + bytes([0, 1, 0x28, 0x82, 0, 16])
        + block2(0, 0),
    )
    seed(
        "client_transfer",
        "combined",
        bytes([0x0E, 100])
        + bytes([2, 0, 0x1B, 0, 0, 0])
        + bytes([3, 1, 0x20, 0, 0, 16]),
    )
    # Regression: a stray Block2 on a 2.31 doesn't change the negotiated response size.
    seed(
        "client_transfer",
        "block2-on-continue",
        bytes.fromhex("0f24626262009d00001c22001a"),
    )
    # Regression: a FETCH that fits one larger block repeats its body on later requests.
    seed(
        "client_transfer",
        "large-fetch-sent-whole",
        bytes.fromhex("312e000028000010850128820810ed"),
    )
    seed(
        "client_transfer",
        "too-large",
        bytes([0x0F, 100])
        + bytes([4, 0, 0x12, 0, 0, 0])
        + bytes([3, 0, 0x12, 0, 0, 0]),
    )


if __name__ == "__main__":
    main()
