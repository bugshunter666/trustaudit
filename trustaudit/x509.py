"""Minimal X.509 reader: enough to audit a trust store without dependencies.

Only the fields a trust-store audit needs are decoded: subject, issuer,
validity dates and the SHA-256 fingerprint of the DER certificate.
"""

from __future__ import annotations

import base64
import hashlib
import re
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import List, Optional, Tuple

PEM_BLOCK = re.compile(
    rb"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S
)

OID_CN = "2.5.4.3"
OID_O = "2.5.4.10"
OID_OU = "2.5.4.11"

# DER identifiers we care about.
TAG_INTEGER = 0x02
TAG_SEQUENCE = 0x30
TAG_SET = 0x31
TAG_OID = 0x06
TAG_UTCTIME = 0x17
TAG_GENTIME = 0x18
TAG_STRING = {0x0C, 0x13, 0x14, 0x16, 0x1E}  # UTF8, Printable, T61, IA5, BMP
TAG_VERSION = 0xA0


class CertError(ValueError):
    pass


def _tlv(data: bytes, i: int) -> Tuple[int, bytes, int]:
    if i + 2 > len(data):
        raise CertError("truncated certificate")
    tag = data[i]
    i += 1
    length = data[i]
    i += 1
    if length & 0x80:
        n = length & 0x7F
        if n == 0 or i + n > len(data):
            raise CertError("bad length")
        length = int.from_bytes(data[i:i + n], "big")
        i += n
    end = i + length
    if end > len(data):
        raise CertError("truncated value")
    return tag, data[i:end], end


def _children(data: bytes) -> List[Tuple[int, bytes]]:
    out = []
    i = 0
    while i < len(data):
        tag, value, i = _tlv(data, i)
        out.append((tag, value))
    return out


def _decode_oid(raw: bytes) -> str:
    if not raw:
        return ""
    parts = [str(raw[0] // 40), str(raw[0] % 40)]
    value = 0
    for byte in raw[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _decode_string(tag: int, raw: bytes) -> str:
    if tag == 0x1E:  # BMPString
        return raw.decode("utf-16-be", "replace")
    return raw.decode("utf-8", "replace")


def _decode_name(raw: bytes) -> dict:
    """Name ::= SEQUENCE OF RelativeDistinguishedName; RDN ::= SET OF AttributeTypeAndValue."""
    out = {}
    for tag, rdn in _children(raw):
        if tag not in (TAG_SET, TAG_SEQUENCE):
            continue
        for atag, attr in _children(rdn):
            if atag != TAG_SEQUENCE:
                continue
            items = _children(attr)
            if len(items) < 2:
                continue
            oid_tag, oid_raw = items[0]
            val_tag, val_raw = items[1]
            if oid_tag != TAG_OID:
                continue
            oid = _decode_oid(oid_raw)
            key = {OID_CN: "CN", OID_O: "O", OID_OU: "OU"}.get(oid)
            if key and key not in out:
                out[key] = _decode_string(val_tag, val_raw)
    return out


def _decode_time(tag: int, raw: bytes) -> Optional[datetime]:
    text = raw.decode("ascii", "replace").strip()
    try:
        if tag == TAG_UTCTIME:
            fmt = "%y%m%d%H%M%SZ"
            dt = datetime.strptime(text, fmt)
            year = dt.year
            dt = dt.replace(year=year)
        elif tag == TAG_GENTIME:
            fmt = "%Y%m%d%H%M%SZ"
            dt = datetime.strptime(text, fmt)
        else:
            return None
    except ValueError:
        return None
    return dt.replace(tzinfo=timezone.utc)


@dataclass
class Certificate:
    sha256: str
    subject_cn: str
    subject_o: str
    issuer_cn: str
    issuer_o: str
    not_after: Optional[datetime]
    der: bytes

    @property
    def label(self) -> str:
        return self.subject_cn or self.subject_o or "(no name)"

    @property
    def self_signed(self) -> bool:
        return self.subject_cn == self.issuer_cn and self.subject_o == self.issuer_o

    def expired(self, now: Optional[datetime] = None) -> bool:
        if self.not_after is None:
            return False
        return self.not_after < (now or datetime.now(timezone.utc))

    def as_dict(self) -> dict:
        return {
            "sha256": self.sha256,
            "subject_cn": self.subject_cn,
            "subject_o": self.subject_o,
            "issuer_cn": self.issuer_cn,
            "issuer_o": self.issuer_o,
            "not_after": self.not_after.isoformat() if self.not_after else None,
        }


def parse_der(der: bytes) -> Certificate:
    tag, body, _ = _tlv(der, 0)
    if tag != TAG_SEQUENCE:
        raise CertError("not a certificate")
    parts = _children(body)
    if not parts:
        raise CertError("empty certificate")
    tbs_tag, tbs = parts[0]
    if tbs_tag != TAG_SEQUENCE:
        raise CertError("bad tbsCertificate")
    fields = _children(tbs)
    if fields and fields[0][0] == TAG_VERSION:
        fields = fields[1:]
    # serial, signature, issuer, validity, subject
    if len(fields) < 5:
        raise CertError("short tbsCertificate")
    issuer = _decode_name(fields[2][1])
    validity = _children(fields[3][1])
    subject = _decode_name(fields[4][1])
    not_after = None
    if len(validity) >= 2:
        not_after = _decode_time(validity[1][0], validity[1][1])
    return Certificate(
        sha256=hashlib.sha256(der).hexdigest(),
        subject_cn=subject.get("CN", ""),
        subject_o=subject.get("O", ""),
        issuer_cn=issuer.get("CN", ""),
        issuer_o=issuer.get("O", ""),
        not_after=not_after,
        der=der,
    )


def load_pem(data: bytes) -> List[Certificate]:
    certs = []
    for match in PEM_BLOCK.finditer(data):
        try:
            der = base64.b64decode(re.sub(rb"\s+", b"", match.group(1)), validate=False)
            certs.append(parse_der(der))
        except (CertError, ValueError):
            continue
    return certs
