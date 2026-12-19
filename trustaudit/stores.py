"""Find the trust stores on this machine and work out where each root came from."""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Tuple

from .x509 import Certificate, load_pem

# Bundles that distributions and runtimes actually consult.
SYSTEM_BUNDLES = [
    ("/etc/ssl/certs/ca-certificates.crt", "Debian/Ubuntu bundle, written by update-ca-certificates"),
    ("/etc/pki/tls/certs/ca-bundle.crt", "RHEL/Fedora bundle, written by update-ca-trust"),
    ("/etc/ssl/cert.pem", "Alpine/macOS style bundle"),
    ("/etc/ssl/certs/ca-bundle.crt", "generic bundle"),
]

# Directories that hold the source certificates a bundle is built from.
DISTRO_SOURCE_DIRS = [
    "/usr/share/ca-certificates",
    "/usr/share/pki/ca-trust-source/anchors",
    "/etc/pki/ca-trust/extracted/pem",
]
LOCAL_SOURCE_DIRS = [
    "/usr/local/share/ca-certificates",
    "/etc/pki/ca-trust/source/anchors",
]

# Product names used by TLS-inspection middleboxes. Matching one of these on a
# root that a machine trusts is a finding, not a footnote.
INSPECTION_VENDORS = [
    "zscaler", "netskope", "palo alto", "fortinet", "blue coat", "bluecoat",
    "cisco umbrella", "kaspersky", "eset", "avast", "avg technologies",
    "bitdefender", "charles proxy", "mitmproxy", "fiddler", "burp suite",
    "proxyman", "squid", "tls inspection", "ssl inspection", "ssl intercept",
    "content inspection", "web gateway", "secure web gateway",
]


@dataclass
class Origin:
    label: str          # distro | local | unknown
    path: str           # file the certificate came from, when known
    note: str = ""      # human sentence


@dataclass
class Store:
    kind: str
    path: str
    description: str
    certs: List[Certificate] = field(default_factory=list)

    @property
    def count(self) -> int:
        return len(self.certs)


@dataclass
class Finding:
    code: str
    title: str
    detail: str
    store: str
    cert: Optional[Certificate] = None
    origin: Optional[Origin] = None
    severity: str = "notice"


def _read(path: str) -> Optional[bytes]:
    try:
        with open(path, "rb") as fh:
            return fh.read()
    except OSError:
        return None


def load_file(path: str) -> List[Certificate]:
    data = _read(path)
    if not data:
        return []
    return load_pem(data)


def source_index(distro_dirs: Optional[List[str]] = None,
                 local_dirs: Optional[List[str]] = None) -> Dict[str, Origin]:
    """Map certificate fingerprint to the file it was installed from."""
    index: Dict[str, Origin] = {}
    for root_dir in (DISTRO_SOURCE_DIRS if distro_dirs is None else distro_dirs):
        for path in glob.iglob(os.path.join(root_dir, "**", "*.crt"), recursive=True):
            for cert in load_file(path):
                index.setdefault(cert.sha256, Origin(
                    "distro", path,
                    "installed by the distribution's ca-certificates package",
                ))
    for root_dir in (LOCAL_SOURCE_DIRS if local_dirs is None else local_dirs):
        for path in glob.iglob(os.path.join(root_dir, "**", "*"), recursive=True):
            if not os.path.isfile(path):
                continue
            for cert in load_file(path):
                index[cert.sha256] = Origin(
                    "local", path,
                    "added locally by an administrator, not by a distribution package",
                )
    return index


def certifi_store() -> Optional[Store]:
    try:
        import certifi  # type: ignore
    except Exception:
        return None
    path = certifi.where()
    certs = load_file(path)
    if not certs:
        return None
    version = getattr(certifi, "__version__", "unknown")
    return Store("python", path, f"certifi {version}, used by Python's requests and urllib3", certs)


def node_store() -> Optional[Store]:
    path = os.environ.get("NODE_EXTRA_CA_CERTS")
    if not path:
        return None
    certs = load_file(path)
    if not certs:
        return None
    return Store("node", path, "NODE_EXTRA_CA_CERTS, appended to Node's built-in roots", certs)


def java_store() -> Optional[Store]:
    candidates = []
    java_home = os.environ.get("JAVA_HOME")
    if java_home:
        candidates.append(os.path.join(java_home, "lib", "security", "cacerts"))
    candidates += glob.glob("/usr/lib/jvm/*/lib/security/cacerts")
    for path in candidates:
        if os.path.isfile(path):
            # Java's cacerts is a JKS/PKCS12 key store, not PEM. Reported as a
            # store that exists but is not read, rather than silently ignored.
            return Store("java", path, "Java cacerts key store (not read by this version)", [])
    return None


def system_stores() -> List[Store]:
    stores = []
    seen = set()
    for path, description in SYSTEM_BUNDLES:
        if path in seen or not os.path.isfile(path):
            continue
        certs = load_file(path)
        if not certs:
            continue
        seen.add(path)
        stores.append(Store("system", path, description, certs))
    return stores


def all_stores() -> List[Store]:
    stores = system_stores()
    for extra in (certifi_store(), node_store(), java_store()):
        if extra is not None:
            stores.append(extra)
    return stores


def vendor_match(cert: Certificate) -> Optional[str]:
    haystack = f"{cert.subject_cn} {cert.subject_o} {cert.issuer_cn} {cert.issuer_o}".lower()
    for vendor in INSPECTION_VENDORS:
        if vendor in haystack:
            return vendor
    return None


def audit(stores: Optional[List[Store]] = None, index: Optional[Dict[str, Origin]] = None) -> List[Finding]:
    stores = stores if stores is not None else all_stores()
    index = index if index is not None else source_index()
    findings: List[Finding] = []

    for store in stores:
        if store.kind == "java":
            findings.append(Finding(
                "store-not-read",
                "A Java trust store exists but was not read",
                f"{store.path} is a JKS/PKCS12 key store. This version does not parse it, so "
                "any root trusted only by Java is invisible here.",
                store.kind,
                severity="info",
            ))
            continue
        for cert in store.certs:
            origin = index.get(cert.sha256)
            if store.kind == "system" and origin is None:
                findings.append(Finding(
                    "unknown-origin",
                    "A root in the system bundle has no source file",
                    f"{cert.label} is in {store.path} but not in any source directory. The bundle "
                    "was edited directly, or its source directory is missing.",
                    store.kind, cert, None, "warning",
                ))
            if store.kind == "system" and origin and origin.label == "local":
                findings.append(Finding(
                    "locally-added",
                    "A root was added locally, not by the distribution",
                    f"{cert.label} comes from {origin.path}.",
                    store.kind, cert, origin, "warning",
                ))
            vendor = vendor_match(cert)
            if vendor:
                findings.append(Finding(
                    "inspection-ca",
                    "A TLS-inspection root is trusted",
                    f"{cert.label} matches {vendor}. Anything signed by this root can be read "
                    "and modified by whoever holds its key.",
                    store.kind, cert, origin, "warning",
                ))
            if cert.expired():
                findings.append(Finding(
                    "expired-root",
                    "An expired root is still installed",
                    f"{cert.label} expired on {cert.not_after.date().isoformat()}.",
                    store.kind, cert, origin, "info",
                ))
    return findings


def summarise(stores: List[Store]) -> List[Tuple[str, str, int, str]]:
    return [(s.kind, s.path, s.count, s.description) for s in stores]
