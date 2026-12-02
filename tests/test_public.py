"""Public smoke tests for OpenSSH certificate authorization."""

from __future__ import annotations

import base64
import hashlib
import struct

import pytest

from sshcert import (
    authorize,
    check_critical_options,
    check_principals,
    check_type,
    check_validity,
    parse_certificate,
    verify_ca,
)

KEY_TYPE = "ssh-ed25519-cert-v01@openssh.com"
CA_KEY = b"\x00\x00\x00\x0bssh-ed25519" + b"\x00\x00\x00\x20" + b"\x22" * 32


def sstr(value):
    raw = value if isinstance(value, bytes) else value.encode("utf-8")
    return struct.pack(">I", len(raw)) + raw


def pairs(items):
    return b"".join(sstr(name) + sstr(value) for name, value in items)


def fingerprint(ca_blob=CA_KEY):
    return "SHA256:" + base64.b64encode(hashlib.sha256(ca_blob).digest()).decode().rstrip("=")


def blob(**overrides):
    fields = {
        "key_type": KEY_TYPE,
        "nonce": b"\x00" * 32,
        "public_key": b"\x11" * 32,
        "serial": 7,
        "type": 1,
        "key_id": "deploy-2026",
        "principals": ["deploy"],
        "valid_after": 1000,
        "valid_before": 2000,
        "critical": [],
        "extensions": [("permit-pty", "")],
        "reserved": b"",
        "ca": CA_KEY,
        "signature": sstr("ssh-ed25519") + sstr(b"\x33" * 64),
    }
    fields.update(overrides)
    body = b"".join(
        [
            sstr(fields["key_type"]),
            sstr(fields["nonce"]),
            sstr(fields["public_key"]),
            struct.pack(">Q", fields["serial"]),
            struct.pack(">I", fields["type"]),
            sstr(fields["key_id"]),
            sstr(b"".join(sstr(item) for item in fields["principals"])),
            struct.pack(">Q", fields["valid_after"]),
            struct.pack(">Q", fields["valid_before"]),
            sstr(pairs(fields["critical"])),
            sstr(pairs(fields["extensions"])),
            sstr(fields["reserved"]),
            sstr(fields["ca"]),
            sstr(fields["signature"]),
        ]
    )
    return base64.b64encode(body).decode("ascii")


def policy(**overrides):
    value = {
        "type": 1,
        "cas": [fingerprint()],
        "options": ["force-command", "source-address", "verify-required"],
        "now": 1500,
    }
    value.update(overrides)
    return value


def test_certificate_fields_are_length_prefixed_and_bounded():
    cert = parse_certificate(blob())
    assert cert["serial"] == 7
    assert cert["type"] == 1
    assert cert["principals"] == ["deploy"]
    assert cert["valid_after"] == 1000
    assert cert["valid_before"] == 2000
    assert cert["critical"] == []
    assert cert["extensions"] == [("permit-pty", b"")]
    assert cert["ca_fingerprint"] == fingerprint()
    raw = base64.b64decode(blob())
    with pytest.raises(ValueError):
        parse_certificate(base64.b64encode(raw[:-6]).decode())
    with pytest.raises(ValueError):
        parse_certificate("not base64 at all!")
    with pytest.raises(ValueError):
        parse_certificate(blob(key_type="ssh-rsa-cert-v01@openssh.com"))


def test_kind_and_certifying_key_are_pinned():
    assert check_type(parse_certificate(blob()), policy())["ok"] is True
    assert check_type(parse_certificate(blob(type=2)), policy())["reason"] == "type"
    assert verify_ca(parse_certificate(blob()), policy())["ok"] is True
    other = b"\x00\x00\x00\x0bssh-ed25519" + b"\x00\x00\x00\x20" + b"\x44" * 32
    assert verify_ca(parse_certificate(blob(ca=other)), policy())["reason"] == "ca"
    assert authorize(blob(ca=other), policy(), "deploy")["reason"] == "ca"


def test_validity_window_is_half_open():
    assert check_validity(parse_certificate(blob()), 1000)["ok"] is True
    assert check_validity(parse_certificate(blob()), 1999)["ok"] is True
    assert check_validity(parse_certificate(blob()), 2000)["reason"] == "validity"
    assert check_validity(parse_certificate(blob()), 999)["reason"] == "validity"
    endless = parse_certificate(blob(valid_after=0, valid_before=0))
    assert check_validity(endless, 10 ** 9)["ok"] is True


def test_principals_are_literal_and_non_empty():
    cert = parse_certificate(blob(principals=["deploy", "root"]))
    assert check_principals(cert, "root")["ok"] is True
    assert check_principals(cert, "deplo")["reason"] == "principal"
    assert check_principals(cert, "deploy@example")["reason"] == "principal"
    empty = parse_certificate(blob(principals=[]))
    assert check_principals(empty, "deploy")["reason"] == "principal"


def test_critical_options_are_enforced():
    good = parse_certificate(blob(critical=[("force-command", b"/usr/bin/id")]))
    assert check_critical_options(good, policy())["ok"] is True
    unknown = parse_certificate(blob(critical=[("no-pty", b"")]))
    assert check_critical_options(unknown, policy())["reason"] == "critical"
    twice = parse_certificate(
        blob(critical=[("force-command", b"/bin/id"), ("force-command", b"/bin/sh")])
    )
    assert check_critical_options(twice, policy())["reason"] == "critical"
    source = parse_certificate(blob(critical=[("source-address", b"10.0.0.0/8,192.168.0.0/33")]))
    assert check_critical_options(source, policy())["reason"] == "critical"
    result = authorize(blob(), policy(), "deploy")
    assert result["ok"] is True
    assert result["key_id"] == "deploy-2026"
    assert result["serial"] == 7