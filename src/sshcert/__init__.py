"""Public interface for the sec8-ssh-cert-ext exercise."""

from .certificate import (
    authorize,
    certificate_digest,
    check_critical_options,
    check_principals,
    check_type,
    check_validity,
    parse_certificate,
    verify_ca,
)

__all__ = [
    "authorize",
    "certificate_digest",
    "check_critical_options",
    "check_principals",
    "check_type",
    "check_validity",
    "parse_certificate",
    "verify_ca",
]