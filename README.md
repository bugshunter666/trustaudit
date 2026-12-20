# trustaudit

[![test](https://github.com/bugshunter666/trustaudit/actions/workflows/test.yml/badge.svg)](https://github.com/bugshunter666/trustaudit/actions/workflows/test.yml)

See which root certificates this machine trusts, which store each one came from, and which
ones do not belong.

```
pipx install git+https://github.com/bugshunter666/trustaudit
```

There is no PyPI package. The repository and its release are the only source; the name is
unclaimed on PyPI, not ours.

```
trustaudit 0.1.0
  3 stores, 225 roots

FINDINGS
  - A Java trust store exists but was not read
    /usr/lib/jvm/java-1.11.0-openjdk-amd64/lib/security/cacerts is a JKS/PKCS12 key store. This version does not parse it, so any root trusted only by Java is invisible here.

STORES
  system  /etc/ssl/certs/ca-certificates.crt  112 roots
          112 from the distribution, 0 added locally, 0 with no source file
          Debian/Ubuntu bundle, written by update-ca-certificates
  python  /usr/local/lib/python3.10/dist-packages/certifi/cacert.pem  113 roots
          112 also present in the system sources, 1 only in this store
          certifi 2026.11.20, used by Python's requests and urllib3
  java    /usr/lib/jvm/java-1.11.0-openjdk-amd64/lib/security/cacerts  not read
          Java cacerts key store (not read by this version)

WHO USES WHICH
  curl, wget, git (OpenSSL build), Python without certifi
      -> /etc/ssl/certs/ca-certificates.crt
  Python's requests, urllib3 and pip (they ship certifi)
      -> /usr/local/lib/python3.10/dist-packages/certifi/cacert.pem
  Java and keytool (key store not read by this version)
      -> /usr/lib/jvm/java-1.11.0-openjdk-amd64/lib/security/cacerts
  node (default build)
      -> its own built-in root list, not a file on disk; NODE_EXTRA_CA_CERTS appends to it
```

_Captured from `trustaudit` on a Linux machine with the Debian bundle, certifi and a Java key store present._


## Why this exists

One machine answers the same TLS question from several places. `curl` reads the system
bundle. Python's `requests` reads certifi, which ships its own copy. Java reads a key store.
Node has its own built-in list. A corporate proxy, an antivirus product or a managed device
can add a root to one of them, and then a connection fails in one runtime and works in
another with no error that says why.

`trustaudit` names each store and its file, says who put each certificate there (the
distribution package, a local administrator, or nothing traceable), and flags the cases that
deserve attention:

- a root added locally rather than by a distribution package
- a root whose name matches a TLS-inspection product (Zscaler, Netskope, Fortinet and similar)
- a root in the system bundle that has no source file
- an expired root still installed
- a trust store that exists but cannot be read by this tool

An unexpected root is the finding, printed first, not a footnote.

## Install

```
pipx install git+https://github.com/bugshunter666/trustaudit
```

or:

```
python3 -m pip install --user git+https://github.com/bugshunter666/trustaudit
```

No dependencies outside the standard library. Written for Python 3.8 or newer; run here on
3.10.

## Use it

```
trustaudit                  # findings, stores, and who consults which store
trustaudit list --all       # every root, with the file it came from
trustaudit save before.json # snapshot today
trustaudit diff before.json # what changed since the snapshot
```

`diff` exits `1` when anything was added or removed, so it works in a cron job or a CI step:

```
trustaudit save /var/lib/trustaudit/baseline.json     # once
trustaudit diff /var/lib/trustaudit/baseline.json     # daily
```

`--json` on any command prints machine readable output. Exit codes: `0` nothing to report,
`1` a finding or a difference, `3` usage error or no store found.

Code 2 is not used by this tool. A usage error exits 3, because the parser's default of 2
would otherwise be indistinguishable from a real result.

## What it reads

| Platform | Store | Read |
|---|---|---|
| Debian/Ubuntu | `/etc/ssl/certs/ca-certificates.crt` | yes, with sources under `/usr/share/ca-certificates` and `/usr/local/share/ca-certificates` |
| RHEL/Fedora | `/etc/pki/tls/certs/ca-bundle.crt` | yes, with sources under `/etc/pki/ca-trust` |
| Python | certifi's `cacert.pem` | yes |
| Node | `NODE_EXTRA_CA_CERTS` file | yes |
| Java | `cacerts` key store | detected, not parsed |

## Limits, honestly

- This version reads Linux trust stores, certifi and `NODE_EXTRA_CA_CERTS`. macOS keychains
  and the Windows certificate store are not read yet, and the tool says so rather than
  reporting an empty result as if it were clean.
- Java's `cacerts` is a JKS/PKCS12 key store. It is detected and named, not parsed, so a root
  trusted only by Java will not appear in the certificate list.
- "Who put it there" means: which file on disk the certificate came from. It does not read
  package databases, so it cannot say which package or which person installed that file.
- The inspection-product check matches product names in the subject and issuer fields. A
  proxy CA with a generic name will not match, and a legitimate CA that happens to share a
  name could. It is a prompt to look, not a verdict.
- It never changes anything: no store is edited, no certificate is removed.
- Root lists change with distribution updates. Compare against a saved snapshot rather than
  against a list from another machine.

## Development

```
git clone https://github.com/bugshunter666/trustaudit
cd trustaudit
python3 -m unittest discover -s tests
```

The X.509 reader is written against the DER structure directly, so the tests do not need
OpenSSL or the `cryptography` package. Fixtures are three self-signed certificates in
`tests/fixtures/`.

## License

MIT
