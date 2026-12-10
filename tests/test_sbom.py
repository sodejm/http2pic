import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest


ROOT = Path(__file__).resolve().parent.parent
GENERATOR = "tools/generate_sbom.py"
INVENTORY = "tools/sbom-inventory.json"
BOM = "sbom.cdx.json"


class SbomTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.inventory = json.loads((ROOT / INVENTORY).read_text(encoding="utf-8"))
        for path in [GENERATOR, INVENTORY, BOM, *self.inventory["files"]]:
            target = self.root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / path, target)
        self.git("init", "--quiet")
        self.git("add", ".")

    def git(self, *args):
        subprocess.run(["git", *args], cwd=self.root, check=True, capture_output=True)

    def generate(self, *args, expected_error=None):
        result = subprocess.run([sys.executable, GENERATOR, *args],
                                cwd=self.root, capture_output=True, text=True)
        if expected_error is None:
            self.assertEqual(result.returncode, 0, result.stderr)
        else:
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn(expected_error, result.stderr)

    def test_regeneration_is_byte_identical(self):
        before = (self.root / BOM).read_bytes()
        self.generate("--check")
        self.generate()
        self.assertEqual((self.root / BOM).read_bytes(), before)

    def test_missing_bom_fails(self):
        (self.root / BOM).unlink()
        self.generate("--check", expected_error="missing or stale")
        self.assertFalse((self.root / BOM).exists())

    def test_stale_bom_fails_without_writing(self):
        (self.root / BOM).write_bytes(b"{}\n")
        self.generate("--check", expected_error="missing or stale")
        self.assertEqual((self.root / BOM).read_bytes(), b"{}\n")

    def test_unreviewed_source_change_blocks_generation(self):
        with (self.root / "index.php").open("ab") as source:
            source.write(b'\n<script src="https://example.invalid/library.js"></script>\n')
        self.generate(expected_error="Review dependency evidence for index.php")
        self.assertEqual((self.root / BOM).read_bytes(), (ROOT / BOM).read_bytes())

    def test_reviewed_asset_change_requires_new_bom(self):
        asset = "js/jquery.min.js"
        file = self.root / asset
        file.write_bytes(file.read_bytes() + b"\n")
        self.inventory["files"][asset]["sha256"] = hashlib.sha256(file.read_bytes()).hexdigest()
        (self.root / INVENTORY).write_text(json.dumps(self.inventory), encoding="utf-8")
        self.generate("--check", expected_error="missing or stale")
        self.generate()
        self.generate("--check")

    def test_new_tracked_asset_needs_classification(self):
        (self.root / "js/new-library.js").write_text("// new", encoding="utf-8")
        self.git("add", "js/new-library.js")
        self.generate(expected_error="Unclassified tracked paths: ['js/new-library.js']")

    def test_missing_inventory_input_fails(self):
        (self.root / "js/jquery.js").unlink()
        self.generate("--check", expected_error="Expected regular file: js/jquery.js")
        self.git("add", "-u")
        self.generate("--check", expected_error="Inventory paths absent from Git: ['js/jquery.js']")

    def test_unknown_dependency_fails(self):
        self.inventory["dependencies"]["http2pic"].append("nonexistent")
        (self.root / INVENTORY).write_text(json.dumps(self.inventory), encoding="utf-8")
        self.generate(expected_error="Unknown component reference in dependencies for http2pic")


if __name__ == "__main__":
    unittest.main()
