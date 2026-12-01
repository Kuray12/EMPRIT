"""Shared input types.

Email: self-hosted deployments (government, banking) frequently use internal mail domains
(.local, .internal, .corp), which generic validators reject as special-use. EMPRIT validates
syntax strictly (RFC 5322 dot-atom local part, RFC 1035 host labels) without requiring a
publicly routable domain."""
from __future__ import annotations

import re
from typing import Annotated

from pydantic import AfterValidator, StringConstraints

_LOCAL = re.compile(r"^[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+(\.[A-Za-z0-9!#$%&'*+/=?^_`{|}~-]+)*$")
_LABEL = re.compile(r"^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?$")


def normalise_email(value: str) -> str:
    if value.count("@") != 1:
        raise ValueError("Enter a valid email address.")
    local, domain = value.rsplit("@", 1)
    if not (1 <= len(local) <= 64) or not _LOCAL.match(local):
        raise ValueError("Enter a valid email address.")
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError as exc:
        raise ValueError("Enter a valid email domain.") from exc
    labels = domain.split(".")
    if len(domain) > 253 or len(labels) < 2 or not all(_LABEL.match(lb) for lb in labels) or labels[-1].isdigit():
        raise ValueError("Enter a valid email domain.")
    return f"{local}@{domain}".lower()


Email = Annotated[str, StringConstraints(strip_whitespace=True, min_length=3, max_length=320), AfterValidator(normalise_email)]

# Sign-in accepts any string up to the limit: format errors must not be distinguishable from
# wrong credentials.
LoginEmail = Annotated[str, StringConstraints(strip_whitespace=True, to_lower=True, min_length=1, max_length=320)]
