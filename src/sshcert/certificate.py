"""OpenSSH certificate inspection for a user facing bastion.

A certificate is a base64 encoded blob of length prefixed fields: the certified
key type, a nonce, the public key, the serial, the certificate type, the key
identifier, the principal list, the validity window, the critical options, the
extensions, a reserved field, the certifying key and the signature.  Every
length is a 32 bit big endian count and every timestamp is a 64 bit big endian
count.  Authorization walks the stages in a fixed order and refuses to look at
later stages once one has failed.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import json

KEY_TYPE = "ssh-ed25519-cert-v01@openssh.com"
CERT_TYPES = {1: "user", 2: "host"}
FOREVER = 0xFFFFFFFFFFFFFFFF
UNLIMITED = (0, FOREVER)
MAX_SIZE = 16 * 1024
NONCE_LENGTH = 32
KEY_LENGTH = 32


def _no(reason):
    """Every refusal has the same field set, with the four value fields empty."""
    return {
        "ok": False,
        "reason": reason,
        "key_id": None,
        "principals": None,
        "serial": None,
        "digest": None,
    }


_bad = _no


def _read_bytes(blob, offset, count):
    if count < 0:
        raise ValueError("certificate is truncated")
    end = offset + count
    if end > len(blob):
        raise ValueError("certificate is truncated")
    return blob[offset:end], end


def _read_uint32(blob, offset):
    raw, offset = _read_bytes(blob, offset, 4)
    return int.from_bytes(raw, "big"), offset


def _read_uint64(blob, offset):
    raw, offset = _read_bytes(blob, offset, 8)
    return int.from_bytes(raw, "big"), offset


def _read_string(blob, offset):
    length, offset = _read_uint32(blob, offset)
    return _read_bytes(blob, offset, length)


def _read_pairs(blob, offset):
    payload, offset = _read_string(blob, offset)
    pairs = []
    inner = 0
    while inner < len(payload):
        name, inner = _read_string(payload, inner)
        value, inner = _read_string(payload, inner)
        try:
            pairs.append((name.decode("utf-8"), value))
        except UnicodeDecodeError as exc:
            raise ValueError("option name is not utf-8") from exc
    return pairs, offset


def _read_text(blob, offset, label, allow_empty=False):
    raw, offset = _read_string(blob, offset)
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("%s is not utf-8" % label) from exc
    if not allow_empty and not text:
        raise ValueError("%s is empty" % label)
    return text, offset


def parse_certificate(encoded):
    """Decode and structurally validate one base64 certificate."""
    if not isinstance(encoded, str) or not encoded:
        raise ValueError("certificate must be base64 text")
    try:
        blob = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("certificate is not base64") from exc
    if len(blob) > MAX_SIZE:
        raise ValueError("certificate is too large")
    key_type, offset = _read_text(blob, 0, "key type")
    if key_type != KEY_TYPE:
        raise ValueError("key type is not supported")
    nonce, offset = _read_string(blob, offset)
    if len(nonce) != NONCE_LENGTH:
        raise ValueError("nonce has the wrong length")
    public_key, offset = _read_string(blob, offset)
    if len(public_key) != KEY_LENGTH:
        raise ValueError("public key has the wrong length")
    serial, offset = _read_uint64(blob, offset)
    cert_type, offset = _read_uint32(blob, offset)
    key_id, offset = _read_text(blob, offset, "key id")
    principals_blob, offset = _read_string(blob, offset)
    principals = []
    inner = 0
    while inner < len(principals_blob):
        principal, inner = _read_string(principals_blob, inner)
        try:
            principals.append(principal.decode("utf-8"))
        except UnicodeDecodeError as exc:
            raise ValueError("principal is not utf-8") from exc
    valid_after, offset = _read_uint64(blob, offset)
    valid_before, offset = _read_uint64(blob, offset)
    critical, offset = _read_pairs(blob, offset)
    extensions, offset = _read_pairs(blob, offset)
    reserved, offset = _read_string(blob, offset)
    if reserved:
        raise ValueError("reserved field must be empty")
    ca_blob, offset = _read_string(blob, offset)
    ca_type, ca_offset = _read_text(ca_blob, 0, "certifying key type")
    ca_key, ca_offset = _read_string(ca_blob, ca_offset)
    if not ca_key:
        raise ValueError("certifying key is empty")
    if ca_offset != len(ca_blob):
        raise ValueError("certifying key has trailing bytes")
    signature_blob, offset = _read_string(blob, offset)
    signature_algorithm, inner = _read_text(signature_blob, 0, "signature algorithm")
    signature, inner = _read_string(signature_blob, inner)
    if not signature:
        raise ValueError("signature is empty")
    if inner != len(signature_blob):
        raise ValueError("signature has trailing bytes")
    if offset != len(blob):
        raise ValueError("certificate has trailing bytes")
    return {
        "key_type": key_type,
        "nonce": nonce,
        "public_key": public_key,
        "serial": serial,
        "type": cert_type,
        "type_name": CERT_TYPES.get(cert_type),
        "key_id": key_id,
        "principals": principals,
        "valid_after": valid_after,
        "valid_before": valid_before,
        "critical": critical,
        "extensions": extensions,
        "ca_type": ca_type,
        "ca_blob": ca_blob,
        "ca_fingerprint": "SHA256:" + base64.b64encode(
            hashlib.sha256(ca_blob).digest()
        ).decode("ascii").rstrip("="),
        "signature_algorithm": signature_algorithm,
        "signature": signature,
    }


def check_type(cert, policy):
    """The certificate kind must match the policy kind."""
    if not isinstance(cert, dict):
        raise ValueError("certificate must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    expected = policy.get("type")
    if isinstance(expected, bool) or not isinstance(expected, int):
        raise ValueError("policy type must be one or two")
    if expected not in CERT_TYPES:
        raise ValueError("policy type must be one or two")
    actual = cert["type"]
    if actual not in CERT_TYPES or actual != expected:
        return _bad("type")
    return {"ok": True, "reason": None}


def check_validity(cert, now):
    """The window is half open: after is included, before is not."""
    if not isinstance(cert, dict):
        raise ValueError("certificate must be a mapping")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("now must be an integer")
    after = cert["valid_after"]
    before = cert["valid_before"]
    if after not in UNLIMITED and now < after:
        return _bad("validity")
    if before not in UNLIMITED and now >= before:
        return _bad("validity")
    return {"ok": True, "reason": None}


def check_principals(cert, target):
    """The requested account must be listed literally."""
    if not isinstance(cert, dict):
        raise ValueError("certificate must be a mapping")
    if not isinstance(target, str) or not target:
        raise ValueError("target must be a non-empty string")
    principals = cert["principals"]
    if not principals or target not in principals:
        return _bad("principal")
    return {"ok": True, "reason": None}


def _digits(text):
    return bool(text) and all("0" <= char <= "9" for char in text)


def _valid_network(text):
    if "/" not in text:
        return False
    address, _, prefix = text.partition("/")
    if len(prefix) > 2 or not _digits(prefix):
        return False
    if int(prefix) > 32:
        return False
    octets = address.split(".")
    if len(octets) != 4:
        return False
    for octet in octets:
        if len(octet) > 3 or not _digits(octet) or int(octet) > 255:
            return False
    return True


def check_critical_options(cert, policy):
    """Critical options are mandatory: unknown ones cannot be ignored."""
    if not isinstance(cert, dict):
        raise ValueError("certificate must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    known = policy.get("options", ())
    if not isinstance(known, (list, tuple)):
        raise ValueError("policy options must be a sequence")
    known_names = set(known)
    seen = set()
    for name, value in cert["critical"]:
        if name in seen or name not in known_names:
            return _bad("critical")
        seen.add(name)
        if name == "force-command":
            if not value:
                return _bad("critical")
        elif name == "source-address":
            try:
                text = value.decode("utf-8")
            except UnicodeDecodeError:
                return _bad("critical")
            networks = text.split(",")
            if not all(_valid_network(item) for item in networks):
                return _bad("critical")
        elif name == "verify-required":
            if value:
                return _bad("critical")
    return {"ok": True, "reason": None}


def verify_ca(cert, policy):
    """The certifying key must be pinned by fingerprint."""
    if not isinstance(cert, dict):
        raise ValueError("certificate must be a mapping")
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    pinned = policy.get("cas")
    if not isinstance(pinned, (list, tuple)) or not pinned:
        raise ValueError("policy cas must be a non-empty sequence")
    if cert["signature_algorithm"] != cert["ca_type"]:
        return _bad("ca")
    if cert["ca_fingerprint"] not in pinned:
        return _bad("ca")
    return {"ok": True, "reason": None}


def certificate_digest(cert):
    """Fold the authorized fields into a stable identifier."""
    if not isinstance(cert, dict):
        raise ValueError("certificate must be a mapping")
    canonical = {
        "key_id": cert["key_id"],
        "principals": sorted(cert["principals"]),
        "serial": cert["serial"],
        "type": cert["type"],
        "valid_after": cert["valid_after"],
        "valid_before": cert["valid_before"],
    }
    payload = json.dumps(canonical, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()[:32]


def authorize(encoded, policy, target):
    """Run the authorization pipeline and report the first failing stage."""
    if not isinstance(policy, dict):
        raise ValueError("policy must be a mapping")
    now = policy.get("now")
    if isinstance(now, bool) or not isinstance(now, int):
        raise ValueError("policy needs an integer now")
    try:
        cert = parse_certificate(encoded)
    except ValueError:
        return _no("shape")
    stages = (
        ("type", lambda: check_type(cert, policy)),
        ("ca", lambda: verify_ca(cert, policy)),
        ("validity", lambda: check_validity(cert, now)),
        ("principal", lambda: check_principals(cert, target)),
        ("critical", lambda: check_critical_options(cert, policy)),
    )
    for name, stage in stages:
        verdict = stage()
        if not verdict["ok"]:
            return _no(verdict["reason"])
    return {
        "ok": True,
        "reason": None,
        "key_id": cert["key_id"],
        "principals": list(cert["principals"]),
        "serial": cert["serial"],
        "digest": certificate_digest(cert),
    }