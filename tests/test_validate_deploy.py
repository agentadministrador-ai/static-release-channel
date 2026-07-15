import importlib.util
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from PIL import Image


ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_PATH = ROOT / "tools" / "validate_deploy.py"
SPEC = importlib.util.spec_from_file_location("validate_deploy", VALIDATOR_PATH)
VALIDATOR = importlib.util.module_from_spec(SPEC)
sys.modules[SPEC.name] = VALIDATOR
SPEC.loader.exec_module(VALIDATOR)


class DeployValidationTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.repo = Path(self.temp.name) / "repo"
        shutil.copytree(
            ROOT,
            self.repo,
            ignore=shutil.ignore_patterns(".git", "__pycache__", "*.pyc"),
        )
        self.site = self.repo / "site"

    def tearDown(self):
        self.temp.cleanup()

    def validate(self):
        return VALIDATOR.validate_repository(self.repo)

    def test_current_repository_is_valid(self):
        report = self.validate()
        self.assertEqual(report["site_files"], 31)
        self.assertGreater(report["bytes"], 0)

    def test_rejects_unexpected_repository_file(self):
        (self.repo / "private-source.env").write_text("PRIVATE=value", encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "repositorio no permitido"):
            self.validate()

    def test_rejects_private_paths_and_credentials(self):
        readme = self.repo / "README.md"
        original = readme.read_text(encoding="utf-8")
        synthetic_path = "C:" + "\\Users\\Private\\App" + "Data\\secret"
        readme.write_text(original + "\n" + synthetic_path, encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "ruta privada"):
            self.validate()
        synthetic_token = "github_" + "pat_" + "ABCDEFGHIJKLMNOPQRSTUVWXYZ123456"
        readme.write_text(original + "\n" + synthetic_token, encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "credencial"):
            self.validate()

    def test_rejects_html_active_content(self):
        index = self.site / "index.html"
        original = index.read_text(encoding="utf-8")
        mutations = (
            ('<main style="color:red">', "style inline"),
            ('<main onclick="alert(1)">', "atributo activo"),
            ('<meta http-equiv="refresh" content="0;url=https://example.test">', "meta refresh"),
            ('<a href="file:///etc/passwd">x</a>', "esquema no permitido"),
        )
        for fragment, message in mutations:
            with self.subTest(fragment=fragment):
                index.write_text(original + fragment, encoding="utf-8")
                with self.assertRaisesRegex(VALIDATOR.DeployValidationError, message):
                    self.validate()

    def test_rejects_duplicate_or_misplaced_html_attributes(self):
        index = self.site / "index.html"
        original = index.read_text(encoding="utf-8")
        index.write_text(
            original + '<a href="https://evil.example" href="/index.html">x</a>',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "duplicado"):
            self.validate()
        index.write_text(original + '<div href="/index.html">x</div>', encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "atributo HTML"):
            self.validate()

    def test_rejects_weak_or_wrong_scope_csp(self):
        headers = self.site / "_headers"
        original = headers.read_text(encoding="utf-8")
        headers.write_text(original.replace("/*", "/nunca/*", 1), encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "ámbito"):
            self.validate()
        headers.write_text(original.replace("default-src 'self'", "default-src *"), encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "CSP"):
            self.validate()
        headers.write_text(original.replace("default-src 'self'", "default-src *; default-src 'self'"), encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "duplicada"):
            self.validate()

    def test_rejects_missing_local_asset_reference(self):
        (self.site / "estaticos" / "estilos.css").unlink()
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "referencia local|requerido"):
            self.validate()

    def test_rejects_missing_required_artifact(self):
        (self.site / "index.html").unlink()
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "requerido"):
            self.validate()

    def test_rejects_fake_jpeg_and_metadata(self):
        image_path = next((self.site / "imagenes").glob("*.jpg"))
        image_path.write_bytes(b"\xff\xd8hidden-secret\xff\xd9")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "JPEG"):
            self.validate()

        source = next((ROOT / "site" / "imagenes").glob("*.jpg"))
        with Image.open(source) as image:
            exif = Image.Exif()
            exif[0x010E] = "private metadata"
            image.save(image_path, format="JPEG", exif=exif)
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "metadatos|marcador no permitido"):
            self.validate()

    def test_rejects_payload_after_jpeg_end(self):
        image_path = next((self.site / "imagenes").glob("*.jpg"))
        image_path.write_bytes(image_path.read_bytes() + b"hidden trailing payload")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "canónico|JPEG"):
            self.validate()

    def test_rejects_directory_symlink_or_junction(self):
        external = Path(self.temp.name) / "external"
        external.mkdir()
        (external / "payload.txt").write_text("public", encoding="utf-8")
        link = self.site / "linked"
        try:
            if os.name == "nt":
                result = subprocess.run(
                    ["cmd.exe", "/c", "mklink", "/J", str(link), str(external)],
                    capture_output=True,
                    text=False,
                )
                if result.returncode:
                    self.skipTest("junction no disponible")
            else:
                link.symlink_to(external, target_is_directory=True)
            with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "reparse|symlink"):
                self.validate()
        finally:
            if link.exists() or link.is_symlink():
                if os.name == "nt":
                    os.rmdir(link)
                else:
                    link.unlink()

    def test_rejects_active_svg_and_css_urls(self):
        logo = self.site / "estaticos" / "logo.svg"
        logo.write_text('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "SVG"):
            self.validate()
        shutil.copy2(ROOT / "site" / "estaticos" / "logo.svg", logo)
        css = self.site / "estaticos" / "estilos.css"
        css.write_text(css.read_text(encoding="utf-8") + '\na{background:url("file:///etc/passwd")}', encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "CSS"):
            self.validate()

    def test_rejects_invalid_rss_date(self):
        rss = self.site / "rss.xml"
        text = rss.read_text(encoding="utf-8")
        rss.write_text(text.replace("Sun, 12 Jul 2026 14:00:00 +0000", "2026-07-12", 1), encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "RSS"):
            self.validate()

    def test_rejects_empty_rss_and_sitemaps(self):
        rss = self.site / "rss.xml"
        original_rss = rss.read_text(encoding="utf-8")
        rss.write_text(
            '<?xml version="1.0" encoding="UTF-8"?><rss version="2.0"><channel>'
            '<title>RX Noticias</title><link>https://rxnoticias.com/</link>'
            '<description>x</description><language>es</language></channel></rss>',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "RSS"):
            self.validate()
        rss.write_text(original_rss, encoding="utf-8")
        sitemap = self.site / "sitemap.xml"
        sitemap.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>'
            '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9"></urlset>',
            encoding="utf-8",
        )
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "sitemap"):
            self.validate()

    def test_rejects_excessive_file_count(self):
        extra = self.site / "extra"
        extra.mkdir()
        for index in range(80):
            (extra / f"{index}.txt").write_text("x", encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "cantidad"):
            self.validate()

    def test_rejects_modified_infrastructure_against_trusted_main(self):
        trusted = Path(self.temp.name) / "trusted"
        shutil.copytree(self.repo, trusted)
        validator = self.repo / "tools" / "validate_deploy.py"
        validator.write_text(validator.read_text(encoding="utf-8") + "\n# weakened", encoding="utf-8")
        with self.assertRaisesRegex(VALIDATOR.DeployValidationError, "infraestructura modificada"):
            VALIDATOR.validate_repository(self.repo, trusted)

    def test_public_workflow_uses_trusted_base_code(self):
        workflow = (ROOT / ".github" / "workflows" / "validate-deploy.yml").read_text(encoding="utf-8")
        self.assertIn("pull_request_target:", workflow)
        self.assertIn("permissions: {}", workflow)
        self.assertIn("contents: read", workflow)
        self.assertIn("persist-credentials: false", workflow)
        self.assertIn("github.event.pull_request.base.sha", workflow)
        self.assertNotIn("github.event.pull_request.head.repo", workflow)
        self.assertNotIn("permissions: write", workflow)
        self.assertRegex(workflow, r"actions/checkout@[0-9a-f]{40}")
        self.assertRegex(workflow, r"actions/setup-python@[0-9a-f]{40}")

    def test_documented_cloudflare_build_command_succeeds(self):
        result = subprocess.run(
            [sys.executable, "tools/validate_deploy.py", "."],
            cwd=self.repo,
            capture_output=True,
            text=True,
            env={**os.environ, "PYTHONDONTWRITEBYTECODE": "1"},
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('"ok": true', result.stdout)


if __name__ == "__main__":
    unittest.main()
