# Scope-down tests: the python/ package is a local CLI, not a network service.
import io, os, sys, tempfile, unittest, contextlib
from pathlib import Path
ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tahsin import cli, parsers


def run_cli(argv):
    err, out = io.StringIO(), io.StringIO()
    with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
        try:
            code = cli.main(argv)
        except SystemExit as e:
            code = e.code
    return code, out.getvalue(), err.getvalue()


class Scope(unittest.TestCase):
    def test_no_network_service_shipped(self):
        self.assertFalse((ROOT / "tahsin" / "api.py").exists())
        self.assertFalse((ROOT / "Dockerfile").exists())
        meta = (ROOT / "pyproject.toml").read_text()
        for word in ("fastapi", "uvicorn", "python-multipart"):
            self.assertNotIn(word, meta)

    def test_no_server_subcommands(self):
        for sub in (["push", "x", "--url", "http://h", "--api-key", "k"], ["keys", "create", "--org", "o"]):
            code, _, _ = run_cli(sub)
            self.assertEqual(code, 2, sub)  # argparse: invalid choice

    def test_analyze_rejects_oversize_before_reading(self):
        with tempfile.NamedTemporaryFile(suffix=".txt", delete=False) as f:
            f.truncate(parsers.MAX_BYTES + 1)  # sparse file
        try:
            orig = Path.read_bytes
            Path.read_bytes = lambda self: (_ for _ in ()).throw(AssertionError("read whole file"))
            try:
                code, _, err = run_cli(["analyze", f.name])
            finally:
                Path.read_bytes = orig
        finally:
            os.unlink(f.name)
        self.assertEqual(code, 1)
        self.assertIn("2 MB", err)
        self.assertNotIn("Traceback", err)

    def test_analyze_errors_are_clean(self):
        code, _, err = run_cli(["analyze", "/nonexistent/file.json"])
        self.assertEqual(code, 1)
        self.assertNotIn("Traceback", err)
        with tempfile.NamedTemporaryFile(suffix=".json", delete=False, mode="w") as f:
            f.write("-----BEGIN RSA PRIVATE KEY-----\nabc\n")
        try:
            code, _, err = run_cli(["analyze", f.name])
        finally:
            os.unlink(f.name)
        self.assertEqual(code, 1)
        self.assertIn("secret", err)
        self.assertNotIn("Traceback", err)

    def test_too_many_files(self):
        code, _, err = run_cli(["analyze"] + ["a.txt"] * 21)
        self.assertEqual(code, 1)
        self.assertIn("20", err)


if __name__ == "__main__":
    unittest.main()
