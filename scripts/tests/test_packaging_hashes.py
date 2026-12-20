import hashlib
import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

SCRIPTS_DIR = Path(__file__).resolve().parent.parent
REPO_ROOT = SCRIPTS_DIR.parent
sys.path.insert(0, str(SCRIPTS_DIR))

import packaging_hashes  # noqa: E402


class PackagingHashesTest(unittest.TestCase):
    def _seed_workspace(self, td):
        root = Path(td)
        shutil.copytree(REPO_ROOT / "packaging", root / "packaging")
        assets = root / "dist"
        assets.mkdir()
        linux_bytes = b"linux-archive-content"
        win_bytes = b"windows-zip-content"
        (assets / "chrome2rust-x86_64-unknown-linux-gnu.tar.gz").write_bytes(linux_bytes)
        (assets / "chrome2rust-x86_64-pc-windows-msvc.zip").write_bytes(win_bytes)
        return (
            root,
            assets,
            hashlib.sha256(linux_bytes).hexdigest(),
            hashlib.sha256(win_bytes).hexdigest(),
        )

    def test_g10_tag_updates_all_manifests_and_renames_winget_dir(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, linux_sha, win_sha = self._seed_workspace(td)
            rc = packaging_hashes.main(
                [
                    "--repo",
                    "chrome2rust",
                    "--version",
                    "2026.12.15-08aa",
                    "--tag",
                    "2026.12.15-08aa",
                    "--assets-dir",
                    str(assets),
                    "--root",
                    str(root),
                ]
            )
            self.assertEqual(rc, 0)

            formula = (root / "packaging/homebrew/chrome2rust.rb").read_text(encoding="utf-8")
            self.assertIn('version "2026.12.15-08aa"', formula)
            self.assertIn("/releases/download/2026.12.15-08aa/chrome2rust-x86_64-unknown-linux-gnu.tar.gz", formula)
            self.assertIn(f'sha256 "{linux_sha}"', formula)
            self.assertNotIn("0.2.2", formula)
            self.assertNotIn("0" * 64, formula)

            base = root / "packaging/winget/manifests/t/TitanHold/chrome2rust"
            self.assertFalse((base / "0.2.2").exists())
            new_dir = base / "2026.12.15-08aa"
            self.assertTrue(new_dir.is_dir())

            ver_yaml = (new_dir / "TitanHold.chrome2rust.yaml").read_text(encoding="utf-8")
            loc_yaml = (new_dir / "TitanHold.chrome2rust.locale.en-US.yaml").read_text(encoding="utf-8")
            inst_yaml = (new_dir / "TitanHold.chrome2rust.installer.yaml").read_text(encoding="utf-8")

            self.assertIn("PackageVersion: 2026.12.15-08aa", ver_yaml)
            self.assertIn("PackageVersion: 2026.12.15-08aa", loc_yaml)
            self.assertIn("ReleaseNotesUrl: https://github.com/TitanHold/chrome2rust/releases/tag/2026.12.15-08aa", loc_yaml)
            self.assertIn("PackageVersion: 2026.12.15-08aa", inst_yaml)
            self.assertIn("ReleaseDate: 2026-12-15", inst_yaml)
            self.assertIn("/releases/download/2026.12.15-08aa/chrome2rust-x86_64-pc-windows-msvc.zip", inst_yaml)
            self.assertIn(f"InstallerSha256: {win_sha}", inst_yaml)

            for content in (ver_yaml, loc_yaml, inst_yaml):
                self.assertNotIn("0.2.2", content)
                self.assertNotIn("0" * 64, content)

    def test_semver_without_tag_defaults_to_v_prefix(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            rc = packaging_hashes.main(
                [
                    "--repo",
                    "chrome2rust",
                    "--version",
                    "0.3.0",
                    "--assets-dir",
                    str(assets),
                    "--root",
                    str(root),
                ]
            )
            self.assertEqual(rc, 0)
            formula = (root / "packaging/homebrew/chrome2rust.rb").read_text(encoding="utf-8")
            self.assertIn('version "0.3.0"', formula)
            self.assertIn("/releases/download/v0.3.0/chrome2rust-x86_64-unknown-linux-gnu.tar.gz", formula)
            loc_yaml = (
                root / "packaging/winget/manifests/t/TitanHold/chrome2rust/0.3.0/TitanHold.chrome2rust.locale.en-US.yaml"
            ).read_text(encoding="utf-8")
            self.assertIn("/releases/tag/v0.3.0", loc_yaml)

    def test_fail_closed_errors(self):
        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Invalid version token (path traversal)
            self.assertEqual(
                packaging_hashes.main(
                    ["--repo", "chrome2rust", "--version", "../evil", "--assets-dir", str(assets), "--root", str(root)]
                ),
                1,
            )
            # Missing release asset
            os.remove(assets / "chrome2rust-x86_64-pc-windows-msvc.zip")
            self.assertEqual(
                packaging_hashes.main(
                    ["--repo", "chrome2rust", "--version", "2026.12.15-08aa", "--assets-dir", str(assets), "--root", str(root)]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Missing Homebrew formula
            os.remove(root / "packaging/homebrew/chrome2rust.rb")
            self.assertEqual(
                packaging_hashes.main(
                    ["--repo", "chrome2rust", "--version", "2026.12.15-08aa", "--assets-dir", str(assets), "--root", str(root)]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Missing WinGet base directory
            shutil.rmtree(root / "packaging/winget")
            self.assertEqual(
                packaging_hashes.main(
                    ["--repo", "chrome2rust", "--version", "2026.12.15-08aa", "--assets-dir", str(assets), "--root", str(root)]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Ambiguous multiple WinGet template dirs
            base = root / "packaging/winget/manifests/t/TitanHold/chrome2rust"
            shutil.copytree(base / "0.2.2", base / "0.2.3")
            self.assertEqual(
                packaging_hashes.main(
                    ["--repo", "chrome2rust", "--version", "2026.12.15-08aa", "--assets-dir", str(assets), "--root", str(root)]
                ),
                1,
            )

        with tempfile.TemporaryDirectory() as td:
            root, assets, _, _ = self._seed_workspace(td)
            # Unmatched placeholder in Homebrew formula
            formula = root / "packaging/homebrew/chrome2rust.rb"
            formula.write_text(formula.read_text(encoding="utf-8").replace("0" * 64, "badhash"), encoding="utf-8")
            self.assertEqual(
                packaging_hashes.main(
                    ["--repo", "chrome2rust", "--version", "2026.12.15-08aa", "--assets-dir", str(assets), "--root", str(root)]
                ),
                1,
            )


if __name__ == "__main__":
    unittest.main()
