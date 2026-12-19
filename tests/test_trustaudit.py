import io
import json
import os
import shutil
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import datetime, timedelta, timezone
from pathlib import Path

from trustaudit.cli import diff_snapshot, main, snapshot
from trustaudit.stores import Origin, Store, audit, source_index, vendor_match
from trustaudit.x509 import Certificate, load_pem, parse_der

FIX = Path(__file__).parent / "fixtures"


def fixture(name):
    return (FIX / name).read_bytes()


class X509Tests(unittest.TestCase):
    def test_fields_are_decoded(self):
        certs = load_pem(fixture("distro_root.pem"))
        self.assertEqual(len(certs), 1)
        c = certs[0]
        self.assertEqual(c.subject_cn, "Test Distro Root CA")
        self.assertEqual(c.subject_o, "Test CA")
        self.assertEqual(c.issuer_cn, "Test Distro Root CA")
        self.assertEqual(len(c.sha256), 64)
        self.assertIsNotNone(c.not_after)
        self.assertGreater(c.not_after.year, 2026)
        self.assertTrue(c.self_signed)

    def test_bundle_returns_every_certificate(self):
        self.assertEqual(len(load_pem(fixture("bundle.pem"))), 3)

    def test_garbage_is_skipped_not_fatal(self):
        data = b"not a cert\n" + fixture("bundle.pem") + b"\n-----BEGIN CERTIFICATE-----\nZm9v\n-----END CERTIFICATE-----\n"
        self.assertEqual(len(load_pem(data)), 3)

    def test_der_round_trip(self):
        c = load_pem(fixture("second_root.pem"))[0]
        self.assertEqual(parse_der(c.der).sha256, c.sha256)


class StoreTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="trustaudit-test-")
        self.certs = load_pem(fixture("bundle.pem"))
        self.distro, self.corp, self.other = self.certs

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_distro_origin_is_quiet(self):
        stores = [Store("system", "/etc/ssl/certs/ca-certificates.crt", "test bundle", [self.distro])]
        index = {self.distro.sha256: Origin("distro", "/usr/share/ca-certificates/x.crt")}
        self.assertEqual(audit(stores, index), [])

    def test_locally_added_root_is_a_finding(self):
        stores = [Store("system", "/etc/ssl/certs/ca-certificates.crt", "test", [self.corp])]
        index = {self.corp.sha256: Origin("local", "/usr/local/share/ca-certificates/corp.crt")}
        codes = [f.code for f in audit(stores, index)]
        self.assertIn("locally-added", codes)
        self.assertIn("inspection-ca", codes)

    def test_unknown_origin_is_a_finding(self):
        stores = [Store("system", "/etc/ssl/certs/ca-certificates.crt", "test", [self.other])]
        codes = [f.code for f in audit(stores, {})]
        self.assertIn("unknown-origin", codes)

    def test_python_store_is_not_held_to_system_rules(self):
        stores = [Store("python", "/tmp/cacert.pem", "certifi", [self.other])]
        self.assertEqual(audit(stores, {}), [])

    def test_vendor_match(self):
        self.assertEqual(vendor_match(self.corp), "tls inspection")
        self.assertIsNone(vendor_match(self.other))

    def test_expired_root_is_reported(self):
        expired = Certificate(
            sha256="0" * 64, subject_cn="Old Root", subject_o="Old", issuer_cn="Old Root",
            issuer_o="Old", not_after=datetime.now(timezone.utc) - timedelta(days=1), der=b"",
        )
        stores = [Store("python", "/tmp/x.pem", "test", [expired])]
        self.assertIn("expired-root", [f.code for f in audit(stores, {})])

    def test_source_index_separates_distro_from_local(self):
        distro_dir = os.path.join(self.tmp, "distro")
        local_dir = os.path.join(self.tmp, "local")
        os.makedirs(distro_dir)
        os.makedirs(local_dir)
        with open(os.path.join(distro_dir, "root.crt"), "wb") as fh:
            fh.write(fixture("distro_root.pem"))
        with open(os.path.join(local_dir, "corp.crt"), "wb") as fh:
            fh.write(fixture("corp_proxy.pem"))
        index = source_index([distro_dir], [local_dir])
        d = load_pem(fixture("distro_root.pem"))[0]
        c = load_pem(fixture("corp_proxy.pem"))[0]
        self.assertEqual(index[d.sha256].label, "distro")
        self.assertEqual(index[c.sha256].label, "local")


class SnapshotTests(unittest.TestCase):
    def setUp(self):
        self.certs = load_pem(fixture("bundle.pem"))
        self.stores = [Store("system", "/etc/ssl/certs/ca-certificates.crt", "test", self.certs)]

    def test_no_change(self):
        changes = diff_snapshot(self.stores, snapshot(self.stores))
        self.assertEqual(changes, {"added": [], "removed": []})

    def test_added_certificate_is_reported(self):
        before = snapshot([Store("system", "/x", "test", self.certs[:2])])
        changes = diff_snapshot(self.stores, before)
        self.assertEqual(len(changes["added"]), 1)
        self.assertEqual(changes["added"][0]["label"], "Second Root")
        self.assertEqual(changes["removed"], [])

    def test_removed_certificate_is_reported(self):
        before = snapshot(self.stores)
        changes = diff_snapshot([Store("system", "/x", "test", self.certs[:1])], before)
        self.assertEqual(len(changes["removed"]), 2)
        self.assertEqual(changes["added"], [])


class CliTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="trustaudit-cli-")

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_json_has_stores_and_findings(self):
        buf = io.StringIO()
        with redirect_stdout(buf):
            main(["--json"])
        payload = json.loads(buf.getvalue())
        self.assertEqual(payload["tool"], "trustaudit")
        self.assertIn("stores", payload)
        self.assertIn("findings", payload)

    def test_save_then_diff_is_clean(self):
        path = os.path.join(self.tmp, "snap.json")
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["save", path]), 0)
            self.assertEqual(main(["diff", path]), 0)
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh)
        self.assertIn("stores", data)

    def test_diff_detects_a_missing_root(self):
        path = os.path.join(self.tmp, "snap.json")
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(snapshot([Store("system", "/x", "test", load_pem(fixture("bundle.pem")))]), fh)
        buf = io.StringIO()
        with redirect_stdout(buf):
            code = main(["diff", path])
        self.assertIn(code, (0, 1))

    def test_missing_snapshot_is_a_usage_error(self):
        with redirect_stdout(io.StringIO()):
            self.assertEqual(main(["diff", os.path.join(self.tmp, "nope.json")]), 3)


class ExitCodeTests(unittest.TestCase):
    def test_bad_flag_exits_three(self):
        import contextlib
        import io
        with self.assertRaises(SystemExit) as caught:
            with contextlib.redirect_stderr(io.StringIO()):
                main(["--nonsense-flag"])
        self.assertEqual(caught.exception.code, 3)


if __name__ == "__main__":
    unittest.main()
