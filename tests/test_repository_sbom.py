import io
import json
import tempfile
import unittest
from contextlib import redirect_stderr
from pathlib import Path

from tools import repository_sbom as sbom


class InventoryTests(unittest.TestCase):
    def setUp(self):
        workspace = self.enterContext(tempfile.TemporaryDirectory())
        self.root = Path(workspace)
        self.source = self.root / sbom.SOURCE
        self.source.write_text(
            '#!/usr/bin/env perl\nuse strict;\nuse Example::Module;\nmy $VERSION = "1.0";\n',
            encoding="utf-8",
        )
        self.install = self.root / "INSTALL"
        self.install.write_text("* Example::Module\n", encoding="utf-8")
        self.inventory = self.root / sbom.INVENTORY

    def check_failure(self, message):
        stderr = io.StringIO()
        with redirect_stderr(stderr):
            self.assertEqual(sbom.main(["--check"], root=self.root), 1)
        self.assertIn(message, stderr.getvalue())

    def test_derives_direct_components_and_unknown_versions(self):
        bom = json.loads(sbom.render(self.root))
        self.assertEqual(bom["metadata"]["component"]["version"], "1.0")
        self.assertEqual([item["name"] for item in bom["components"]], ["Perl", "Example::Module", "strict"])
        self.assertTrue(all("version" not in component for component in bom["components"]))
        self.assertEqual(bom["dependencies"][0]["dependsOn"], [item["bom-ref"] for item in bom["components"]])
        self.assertEqual(bom["compositions"][0]["aggregate"], "incomplete")

    def test_missing_inventory_fails_and_regeneration_is_reproducible(self):
        self.check_failure("missing or stale")
        self.assertEqual(sbom.main([], root=self.root), 0)
        original = self.inventory.read_bytes()
        self.assertEqual(sbom.main(["--check"], root=self.root), 0)
        self.assertEqual(sbom.main([], root=self.root), 0)
        self.assertEqual(self.inventory.read_bytes(), original)

    def test_invalid_or_incomplete_output_fails_without_rewriting(self):
        for contents in (b"not json", b"{\"bomFormat\": \"CycloneDX\"}\n"):
            with self.subTest(contents=contents):
                self.inventory.write_bytes(contents)
                self.check_failure("missing or stale")
                self.assertEqual(self.inventory.read_bytes(), contents)

    def test_new_direct_module_makes_inventory_stale(self):
        self.inventory.write_bytes(sbom.render(self.root))
        with self.source.open("a", encoding="utf-8") as source:
            source.write("require Example::Second;\n")
        self.check_failure("missing or stale")
        self.assertIn("Example::Second", [item["name"] for item in json.loads(sbom.render(self.root))["components"]])

    def test_install_input_is_checked(self):
        self.inventory.write_bytes(sbom.render(self.root))
        self.install.write_text("New installation text\n* Example::Module\n", encoding="utf-8")
        self.check_failure("missing or stale")
        self.install.write_text("* Example::Undeclared\n", encoding="utf-8")
        self.check_failure("without a direct import: Example::Undeclared")

    def test_unsupported_declaration_needs_inventory_support(self):
        with self.source.open("a", encoding="utf-8") as source:
            source.write("use Example::Second 2.3;\n")
        self.check_failure("unsupported Perl dependency declaration")

    def test_additional_perl_source_needs_inventory_support(self):
        (self.root / "Extra.pm").touch()
        self.check_failure("add inventory support for Extra.pm")

    def test_missing_source_fails_even_with_previous_inventory(self):
        self.inventory.write_bytes(sbom.render(self.root))
        self.source.unlink()
        self.check_failure(sbom.SOURCE)

    def test_symlinked_source_fails_even_with_identical_contents(self):
        self.inventory.write_bytes(sbom.render(self.root))
        original = self.source.rename(self.root / "original.txt")
        self.source.symlink_to(original)
        self.check_failure(f"{sbom.SOURCE} must be a regular file")
