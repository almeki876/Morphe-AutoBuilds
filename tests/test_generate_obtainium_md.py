import json
import re
import tempfile
import unittest
import urllib.parse
from pathlib import Path

from scripts.generate_obtainium_md import (
    apk_filter,
    parse_catalog,
    render,
    render_import_files,
)

ROOT = Path(__file__).resolve().parents[1]


def _filters(text: str) -> dict[str, str]:
    result = {}
    for name, href in re.findall(r'### (.+)\n\n<a href="([^"]+)"', text):
        raw = urllib.parse.parse_qs(urllib.parse.urlparse(href).query)["r"][0]
        payload = json.loads(raw[len("obtainium://app/") :])
        result[name] = json.loads(payload["additionalSettings"])["apkFilterRegEx"]
    return result


class ApkFilterTests(unittest.TestCase):
    def test_escapes_segments(self):
        self.assertEqual(
            apk_filter("prime-video-android-tv", "ajstrick81-clone", ["prime-video-android-tv"]),
            r"^prime\-video\-android\-tv-.*-ajstrick81\-clone-.*\.apk$",
        )

    def test_source_prefix_lookahead(self):
        """A base source's filter must not swallow its clone's assets."""
        apps = ["prime-video-android-tv"]
        sources = ["ajstrick81", "ajstrick81-clone"]
        self.assertEqual(
            apk_filter("prime-video-android-tv", "ajstrick81", apps, sources),
            r"^prime\-video\-android\-tv-.*-ajstrick81-(?!clone-).*\.apk$",
        )
        self.assertEqual(
            apk_filter("prime-video-android-tv", "ajstrick81-clone", apps, sources),
            r"^prime\-video\-android\-tv-.*-ajstrick81\-clone-.*\.apk$",
        )

    def test_prefix_lookahead(self):
        apps = ["youtube", "youtube-music"]
        self.assertEqual(
            apk_filter("youtube", "morphe", apps),
            r"^youtube-(?!music-).*-morphe-.*\.apk$",
        )
        self.assertEqual(
            apk_filter("youtube-music", "morphe", apps),
            r"^youtube\-music-.*-morphe-.*\.apk$",
        )
        brave_apps = ["brave", "brave-beta", "brave-nightly"]
        self.assertEqual(
            apk_filter("brave", "dh6k", brave_apps),
            r"^brave-(?!beta-|nightly-).*-dh6k-.*\.apk$",
        )


class CatalogRenderTests(unittest.TestCase):
    def test_current_catalog_is_stable(self):
        """Regenerating the committed catalog must be a no-op."""
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        self.assertEqual(
            render(text, config_path=ROOT / "my-patch-config.json", source_root=ROOT / "sources"),
            text,
        )

    def test_clone_button_follows_base_button(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        _header, sections = parse_catalog(text)
        ajstrick = next(s for s in sections if "ajstrick81" in s["url"])
        names = [entry["name"] for entry in ajstrick["entries"]]
        base = names.index("Prime Video (Android TV)")
        self.assertEqual(names[base + 1], "Prime Video (Android TV) (Clone)")
        self.assertEqual(
            _filters(text)["Prime Video (Android TV) (Clone)"],
            r"^prime\-video\-android\-tv-.*-ajstrick81\-clone-.*\.apk$",
        )

    def test_missing_target_gains_a_button_and_stale_one_is_dropped(self):
        existing = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        header, sections = parse_catalog(existing)
        dh6k = next(s for s in sections if "dh6k" in s["url"])
        brave = next(e for e in dh6k["entries"] if e["name"] == "Brave")
        text = header + f"## [{dh6k['label'] }]({dh6k['url']})\n\n"
        text += (
            f"### Brave\n\n<a href=\"{brave['href']}\">"
            '<img src="x" alt="Get it on Obtainium" width="180"></a>\n\n'
        )
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(
                json.dumps(
                    {
                        "patch_list": [
                            {"app_name": "brave", "source": "dh6k"},
                            {"app_name": "brave-beta", "source": "dh6k"},
                        ]
                    }
                ),
                encoding="utf-8",
            )
            rendered = render(text, config_path=config_path, source_root=ROOT / "sources")
        filters = _filters(rendered)
        self.assertEqual(filters["Brave Beta"], r"^brave\-beta-.*-dh6k-.*\.apk$")
        self.assertNotIn("Brave Nightly", filters)

    def test_misplaced_entry_moves_to_its_sources_section(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        _header, sections = parse_catalog(text)
        rookie = next(s for s in sections if "RookieEnough" in s["url"])
        self.assertNotIn("Amazon Shopping", [e["name"] for e in rookie["entries"]])
        rushiranpise = next(s for s in sections if "rushiranpise" in s["url"])
        self.assertIn("Amazon Shopping", [e["name"] for e in rushiranpise["entries"]])


class ImportFileTests(unittest.TestCase):
    def _files(self):
        text = (ROOT / "Morphe-AutoBuilds-Obtainium.md").read_text(encoding="utf-8")
        return text, render_import_files(
            text, config_path=ROOT / "my-patch-config.json", source_root=ROOT / "sources"
        )

    def test_import_payloads_are_the_button_payloads(self):
        text, files = self._files()
        _header, sections = parse_catalog(text)
        button_payloads = [e["payload"] for s in sections for e in s["entries"]]
        imported = json.loads(files["obtainium-apps.json"])["apps"]
        self.assertEqual(imported, button_payloads)
        ids = [p["id"] for p in imported]
        self.assertEqual(len(ids), len(set(ids)), "import ids must be unique")

    def test_import_generation_is_deterministic(self):
        _text, first = self._files()
        _text2, second = self._files()
        self.assertEqual(first, second)

    def test_subsets_partition_the_full_import(self):
        _text, files = self._files()
        full = json.loads(files["obtainium-apps.json"])["apps"]
        subset_ids = []
        for name, content in files.items():
            if name.startswith("obtainium/"):
                subset_ids.extend(p["id"] for p in json.loads(content)["apps"])
        self.assertEqual(sorted(subset_ids), sorted(p["id"] for p in full))
        jason = json.loads(files["obtainium/obtainium-apps-jason.json"])["apps"]
        self.assertEqual([p["name"] for p in jason], ["Gboard (Jason + Adobo + Morning-Entree)"])

    def test_new_button_requires_a_template(self):
        with tempfile.TemporaryDirectory() as tmp:
            config_path = Path(tmp) / "config.json"
            config_path.write_text(
                json.dumps({"patch_list": [{"app_name": "brave", "source": "dh6k"}]}),
                encoding="utf-8",
            )
            with self.assertRaises(ValueError):
                render("# empty\n", config_path=config_path, source_root=ROOT / "sources")


if __name__ == "__main__":
    unittest.main()
