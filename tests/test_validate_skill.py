"""Tests for validate_skill.py: the package boundary of a skill folder.

Run: python -m unittest discover -s tests -p "test_*.py". Needs PyYAML, like the validator. The symlink tests
skip where the platform cannot create symlinks (Windows without the privilege); CI on Linux runs them.
"""

import os
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import validate_skill  # noqa: E402

SKILL_MD = "---\nname: demo\ndescription: A demonstration skill.\n---\n\n# Demo\n"


class PackageBoundaryTests(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name).resolve()
        self.skill = self.root / "skills" / "demo"
        self.skill.mkdir(parents=True)
        (self.skill / "SKILL.md").write_text(SKILL_MD, encoding="utf-8")
        self.outside = self.root / "outside"
        self.outside.mkdir()
        (self.outside / "notes.md").write_text("No links here.\n", encoding="utf-8")

    def write(self, relative, text):
        path = self.skill / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
        return path

    def link(self, path, target, directory=False):
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.symlink(target, path, target_is_directory=directory)
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"cannot create symlinks here: {exc}")

    def assert_reported(self, needle):
        errors = validate_skill.validate(self.root)
        self.assertTrue(any(needle in error for error in errors), errors)

    def test_a_plain_package_passes(self):
        self.assertEqual([], validate_skill.validate(self.root))

    def test_a_link_out_of_any_markdown_file_is_reported(self):
        """Every Markdown file is checked wherever it sits, and whatever the case of its extension."""
        relatives = ("README.md", "scripts/NOTES.md", "references/GUIDE.MD")
        for relative in relatives:
            document = self.skill / relative
            target = os.path.relpath(self.outside / "notes.md", document.parent).replace(os.sep, "/")
            self.write(relative, f"[out]({target})\n")
        for relative in relatives:
            with self.subTest(relative):
                self.assert_reported(f"demo/{relative}: ")

    def test_a_symlinked_markdown_file_is_reported(self):
        self.link(self.skill / "references" / "external.md", self.outside / "notes.md")
        self.assert_reported("demo/references/external.md: symlinks are not allowed")

    def test_a_symlinked_directory_is_reported(self):
        self.link(self.skill / "extra", self.outside, directory=True)
        self.assert_reported("demo/extra: symlinks are not allowed")

    def test_a_symlinked_skill_folder_is_reported(self):
        elsewhere = self.root / "elsewhere" / "demo"
        elsewhere.parent.mkdir()
        shutil.move(str(self.skill), str(elsewhere))
        self.link(self.skill, elsewhere, directory=True)
        self.assert_reported("skills/demo: skill folder must not be a symlink")

    def test_a_symlinked_skills_directory_is_reported(self):
        elsewhere = self.root / "elsewhere" / "skills"
        elsewhere.parent.mkdir()
        shutil.move(str(self.root / "skills"), str(elsewhere))
        self.link(self.root / "skills", elsewhere, directory=True)
        self.assert_reported("skills/: must be a real directory")

    def test_dangling_and_file_symlinks_in_skills_are_reported(self):
        """is_dir() follows links, so these two used to be filtered out before any symlink check."""
        self.link(self.root / "skills" / "dangling", self.root / "nowhere")
        self.link(self.root / "skills" / "to-file", self.outside / "notes.md")
        for name in ("dangling", "to-file"):
            with self.subTest(name):
                self.assert_reported(f"skills/{name}: skill folder must not be a symlink")


if __name__ == "__main__":
    unittest.main()
