#!/usr/bin/env python3
"""Author the component-manifest row that installs ACT with the FFXIV parsing plugin.

Everything third-party comes straight from its official release, pinned by sha256. The only bytes
this launcher authors are ACT's seeded settings file and the game-access helper (built from
tools/game-access by scripts/build-game-access.sh), each packed here as a byte-for-byte reproducible
tar.gz for the launcher's own site to host under --host-url. The row it prints is unsigned: it is
pasted into the component manifest, which is then signed.

    python3 -I scripts/act-program-row.py build --out DIR --host-url URL --game-access EXE \\
        --game-version VER [--runner GE-Proton@11-12 ...] [--from DIR]
    python3 -I scripts/act-program-row.py selftest

`--from DIR` reads the upstream zips from DIR instead of downloading them; they are verified against
the same pins either way.

What the row encodes, each taken from ACT 3.8.5.288 and FFXIV_ACT_Plugin 3.0.3.5 as shipped:
- ACT runs with `-portable`, so its settings, logs and plugins stay under its own folder in the
  prefix rather than in the Windows profile.
- The seeded settings register the plugin, so ACT's first-run wizard (shown only when no settings
  file exists) never appears, and turn off `cbAutoCheck`, which gates both ACT's own update check and
  the plugin's.
- The plugin ships Deucalion as `deucalion-<v>.distrib.dll` and renames it to `deucalion-<v>.dll` on
  its first start. The row places it under the final name, so the install is never seen as changed.
- Deucalion's named pipe is `deucalion-<game pid>`, claimed as `pipe:deucalion` so nothing else that
  wants it can run beside ACT.
- The game withholds the right to write into its process, which under wine also hides it from .NET's
  process list, so the plugin would never find it. The row names the game-access helper, which the
  launcher runs in the game's session before ACT starts.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import io
import json
import re
import sys
import tarfile
import tempfile
import unittest
import urllib.request
import zipfile
from pathlib import Path, PurePosixPath

ACT = {
    "url": "https://github.com/EQAditu/AdvancedCombatTracker/releases/download/3.8.5.288/ACTv3.zip",
    "sha256": "1a0ca91375d79daf3d2cbbb2920c90dbc40f3be2421cdc6765d93e27bf25e4b0",
    "version": "3.8.5.288",
    "must_hold": ["Advanced Combat Tracker.exe", "Advanced Combat Tracker.exe.config"],
}
PLUGIN = {
    "url": "https://github.com/ravahn/FFXIV_ACT_Plugin/releases/download/3.0.3.5/FFXIV_ACT_Plugin_3.0.3.5.zip",
    "sha256": "9e1487831e9b9d89a4452cb75cec4cbef578ab43b2246733eb1ecce03cb28011",
    "version": "3.0.3.5",
    "must_hold": ["FFXIV_ACT_Plugin.dll"],
}

INSTALL_DIR = "Apogee/ACT"
PLUGIN_DIR = INSTALL_DIR + "/Plugins/FFXIV_ACT_Plugin"
SETTINGS_FILE = "Config/Advanced Combat Tracker.config.xml"
GAME_ACCESS = "apogee-game-access.exe"
DESKTOP_KEY = "HKCU\\Control Panel\\Desktop"
# Installed by Microsoft's .NET 4.x setup and absent under wine-mono, so it proves the real runtime.
DOTNET_PROOF = "windows/Microsoft.NET/Framework64/v4.0.30319/clr.dll"
DISTRIB = re.compile(r"^(deucalion-[0-9][0-9.]*)\.distrib\.dll$", re.IGNORECASE)
MAX_DOWNLOAD = 64 * 1024 * 1024

# ACT reads `<CheckBox Name=… Value=…/>` inside `<SettingsSerializer>` and `<Plugin Enabled Path/>`
# inside `<ActPlugins>`, with plugin paths relative to ACT's folder in portable mode. Anything it does
# not find keeps its default, and it rewrites the whole file on its first save.
SETTINGS_XML = "\r\n".join([
    '<?xml version="1.0" encoding="utf-8"?>',
    "<Config>",
    "    <SettingsSerializer>",
    '        <CheckBox Name="cbAutoCheck" Value="False" />',
    "    </SettingsSerializer>",
    "    <ActPlugins>",
    '        <Plugin Enabled="True" Path="Plugins\\FFXIV_ACT_Plugin\\FFXIV_ACT_Plugin.dll" />',
    "    </ActPlugins>",
    "</Config>",
    "",
]).encode("utf-8")


class RowError(Exception):
    pass


def parse_runners(specs: list[str]) -> list[tuple[str, str]]:
    runners = []
    for spec in specs:
        name, _, version = spec.partition("@")
        if not name or not version:
            raise RowError("--runner must be NAME@VERSION")
        if (name, version) not in runners:
            runners.append((name, version))
    return runners


def sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def fetch(spec: dict, local: Path | None) -> bytes:
    name = spec["url"].rsplit("/", 1)[1]
    if local is not None:
        data = (local / name).read_bytes()
    else:
        if not spec["url"].startswith("https://"):
            raise RowError(f"{spec['url']} is not https")
        with urllib.request.urlopen(spec["url"], timeout=120) as response:
            data = response.read(MAX_DOWNLOAD + 1)
        if len(data) > MAX_DOWNLOAD:
            raise RowError(f"{name} is larger than any release of it")
    if sha256(data) != spec["sha256"]:
        raise RowError(f"{name} does not match its pin (got {sha256(data)})")
    return data


def members(data: bytes, what: str) -> list[str]:
    """Every file in a zip, refusing anything that would land outside the folder it unpacks into."""
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        names = []
        for info in archive.infolist():
            if info.is_dir():
                continue
            path = PurePosixPath(info.filename.replace("\\", "/"))
            if path.is_absolute() or ".." in path.parts or ":" in info.filename:
                raise RowError(f"{what} holds {info.filename!r}, which leaves its folder")
            names.append(str(path))
        return names


def check_holds(names: list[str], spec: dict, what: str) -> None:
    missing = [n for n in spec["must_hold"] if n not in names]
    if missing:
        raise RowError(f"{what} no longer holds {missing}: the row was written for another layout")


def deucalion_rename(names: list[str]) -> dict[str, str]:
    """The one Deucalion build the plugin ships, mapped to the name its first start gives it."""
    found = [(n, DISTRIB.match(n)) for n in names]
    found = [(n, m) for n, m in found if m]
    if len(found) != 1:
        raise RowError(f"expected exactly one deucalion-*.distrib.dll in the plugin, found {len(found)}")
    name, match = found[0]
    return {name: match.group(1) + ".dll"}


def pack(files: list[tuple[str, bytes]]) -> bytes:
    """Files as a tar.gz that is identical on every run: fixed times, owner and mode, sorted names."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        dirs = sorted({str(p) for name, _ in files for p in PurePosixPath(name).parents if str(p) != "."})
        for directory in dirs:
            info = tarfile.TarInfo(directory)
            info.type, info.mode, info.mtime = tarfile.DIRTYPE, 0o755, 0
            tar.addfile(info)
        for name, data in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    packed = io.BytesIO()
    with gzip.GzipFile(fileobj=packed, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return packed.getvalue()


def settings_archive() -> bytes:
    return pack([(SETTINGS_FILE, SETTINGS_XML)])


def game_access_archive(helper: bytes) -> bytes:
    if helper[:2] != b"MZ":
        raise RowError("the game-access helper is not a Windows executable")
    return pack([(GAME_ACCESS, helper)])


def authored(settings_sha: str, access_sha: str) -> str:
    """A short, stable name for the exact bytes this launcher authors for the row."""
    return sha256((settings_sha + access_sha).encode())[:8]


def row(host: str, settings_sha: str, access_sha: str, rename: dict[str, str], game_version: str,
        runners: list[tuple[str, str]]) -> dict:
    exe = INSTALL_DIR + "/Advanced Combat Tracker.exe"
    settings = INSTALL_DIR + "/" + SETTINGS_FILE
    helper = INSTALL_DIR + "/" + GAME_ACCESS
    return {
        "name": "act",
        # The prefix records each step against the version, so the bytes this launcher authors are
        # part of it: a rebuilt helper or new settings must reinstall, not pass as already installed.
        "version": f"{ACT['version']}+plugin-{PLUGIN['version']}+apogee-{authored(settings_sha, access_sha)}",
        "tier": "best_effort",
        "note": "Runs in the game's wine session with the FFXIV parsing plugin.",
        "caveats": [
            "ACT and its FFXIV plugin are third-party programs that read the game's memory and "
            "network traffic, and run with your account's access to this computer.",
        ],
        "game_versions": [game_version],
        "runners": [{"name": name, "version": version} for name, version in runners],
        "claims": ["pipe:deucalion"],
        "steps": [
            # First: ACT and its overlay plugin need the real .NET Framework; on wine-mono the plugin's
            # browser engine hangs ACT. winetricks fetches Microsoft's installers and checks them.
            {"name": "act-dotnet",
             "reason": "The .NET Framework 4.8 runtime ACT and its plugins are built for.",
             "verify": [DOTNET_PROOF],
             "ops": [{"winetricks": {"verb": "dotnet48"}}]},
            {"name": "act-files", "reason": "ACT itself, from its official release.",
             "verify": [exe],
             "ops": [{"files": {"url": ACT["url"], "sha256": ACT["sha256"],
                                "archive": {"format": "zip"}, "into": INSTALL_DIR}}]},
            {"name": "act-plugin", "reason": "The FFXIV parsing plugin, from its official release.",
             "verify": [PLUGIN_DIR + "/FFXIV_ACT_Plugin.dll"],
             "ops": [{"files": {"url": PLUGIN["url"], "sha256": PLUGIN["sha256"],
                                "archive": {"format": "zip"}, "into": PLUGIN_DIR,
                                "rename": rename}}]},
            {"name": "act-settings", "seeded": True,
             "reason": "Registers the plugin and turns off the update check, once; later settings are the user's.",
             "verify": [settings],
             "ops": [{"files": {"url": host + "act-settings.tar.gz", "sha256": settings_sha,
                                "archive": {"format": "tar.gz"}, "into": INSTALL_DIR}}]},
            {"name": "act-cleartype",
             "reason": "Smooths text as Windows does by default; a fresh prefix draws ACT's text unsmoothed.",
             "ops": [{"registry": {"key": DESKTOP_KEY, "name": name, "type": kind, "value": value}}
                     for name, kind, value in (("FontSmoothing", "string", "2"),
                                               ("FontSmoothingType", "dword", "2"),
                                               ("FontSmoothingGamma", "dword", "1400"),
                                               ("FontSmoothingOrientation", "dword", "1"))]},
            {"name": "act-game-access",
             "reason": "The launcher's helper that gives programs beside the game access to it.",
             "verify": [helper],
             "ops": [{"files": {"url": host + "act-game-access.tar.gz", "sha256": access_sha,
                                "archive": {"format": "tar.gz"}, "into": INSTALL_DIR}}]},
        ],
        "start": {"program": exe, "args": ["-portable"], "trigger": "with_game"},
        "game_access": helper,
        "updater_keys": [{"file": settings, "format": "xml_setting", "key": "cbAutoCheck", "off": "False"}],
        # The plugin opens this log at start whether or not it finds the game; this line is written
        # only once it has found the game and loaded its network hook into it.
        "evidence": {"path": INSTALL_DIR + "/FFXIVLogs", "window_s": 180,
                     "contains": "Successfully injected Deucalion"},
    }


def build(args) -> int:
    local = Path(args.from_dir) if args.from_dir else None
    runners = parse_runners(args.runner or ["GE-Proton@11-12"])
    host = args.host_url if args.host_url.endswith("/") else args.host_url + "/"
    if not host.startswith("https://"):
        raise RowError("--host-url must be https")
    access = game_access_archive(Path(args.game_access).read_bytes())
    act = fetch(ACT, local)
    check_holds(members(act, "ACT"), ACT, "ACT")
    plugin = fetch(PLUGIN, local)
    plugin_names = members(plugin, "the plugin")
    check_holds(plugin_names, PLUGIN, "the plugin")
    rename = deucalion_rename(plugin_names)
    settings = settings_archive()
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / "act-settings.tar.gz").write_bytes(settings)
    (out / "act-game-access.tar.gz").write_bytes(access)
    text = json.dumps(row(host, sha256(settings), sha256(access), rename, args.game_version, runners), indent=2)
    (out / "act-row.json").write_text(text + "\n")
    print(text)
    for name, data in (("act-settings.tar.gz", settings), ("act-game-access.tar.gz", access)):
        print(f"{name} sha256 {sha256(data)} ({len(data)} bytes) -> host at {host}{name}", file=sys.stderr)
    return 0


class SelfTest(unittest.TestCase):
    @staticmethod
    def zip_of(names):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as z:
            for n in names:
                z.writestr(n, b"x")
        return raw.getvalue()

    def test_the_settings_archive_is_reproducible_and_holds_one_file(self):
        self.assertEqual(settings_archive(), settings_archive())
        with tarfile.open(fileobj=io.BytesIO(settings_archive())) as tar:
            files = [m.name for m in tar.getmembers() if m.isfile()]
            self.assertEqual(files, [SETTINGS_FILE])
            body = tar.extractfile(SETTINGS_FILE).read()
        self.assertIn(b'<CheckBox Name="cbAutoCheck" Value="False" />', body)

    def test_the_deucalion_rename_needs_exactly_one_build(self):
        self.assertEqual(deucalion_rename(["a.dll", "deucalion-1.5.1.distrib.dll"]),
                         {"deucalion-1.5.1.distrib.dll": "deucalion-1.5.1.dll"})
        for names in (["a.dll"], ["deucalion-1.distrib.dll", "deucalion-2.distrib.dll"]):
            with self.assertRaises(RowError):
                deucalion_rename(names)

    def test_a_zip_member_that_leaves_its_folder_is_refused(self):
        for bad in ("../x.dll", "/abs.dll", "C:/x.dll", "a/../../x.dll"):
            with self.assertRaises(RowError, msg=bad):
                members(self.zip_of([bad]), "t")
        self.assertEqual(members(self.zip_of(["a/b.dll"]), "t"), ["a/b.dll"])

    def test_a_layout_change_upstream_is_caught(self):
        with self.assertRaises(RowError):
            check_holds(["other.exe"], ACT, "ACT")

    def test_a_pin_mismatch_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            name = ACT["url"].rsplit("/", 1)[1]
            (Path(d) / name).write_bytes(b"not act")
            with self.assertRaises(RowError):
                fetch(ACT, Path(d))

    def test_the_row_starts_only_what_its_steps_place(self):
        r = row("https://example.invalid/", "0" * 64, "1" * 64, {"d.distrib.dll": "d.dll"}, "v", [("GE-Proton", "11-12")])
        step = {s["name"]: s for s in r["steps"]}
        self.assertEqual(r["start"]["program"], step["act-files"]["verify"][0])
        self.assertEqual(r["updater_keys"][0]["file"], step["act-settings"]["verify"][0])
        self.assertTrue(step["act-settings"]["seeded"])
        self.assertEqual(r["steps"][0]["name"], "act-dotnet")
        self.assertEqual(step["act-dotnet"]["verify"], [DOTNET_PROOF])
        access = next(s for s in r["steps"] if s["name"] == "act-game-access")
        self.assertEqual(r["game_access"], access["verify"][0])
        self.assertFalse(access.get("seeded", False))
        other = row("https://example.invalid/", "0" * 64, "2" * 64, {}, "v", [("GE-Proton", "11-12")])
        self.assertNotEqual(r["version"], other["version"], "a rebuilt helper must change the version")

    def test_the_helper_archive_holds_only_an_executable(self):
        with self.assertRaises(RowError):
            game_access_archive(b"#!/bin/sh")
        with tarfile.open(fileobj=io.BytesIO(game_access_archive(b"MZ rest"))) as tar:
            self.assertEqual([m.name for m in tar.getmembers() if m.isfile()], [GAME_ACCESS])


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", required=True)
    b.add_argument("--host-url", required=True, help="https base the two authored archives are served from")
    b.add_argument("--game-access", required=True, help="apogee-game-access.exe from scripts/build-game-access.sh")
    b.add_argument("--game-version", required=True)
    b.add_argument("--runner", action="append",
                   help="NAME@VERSION of a runner the row is validated on; repeat for each (default GE-Proton@11-12)")
    b.add_argument("--from", dest="from_dir")
    sub.add_parser("selftest")
    args = parser.parse_args()
    if args.command == "selftest":
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    try:
        return build(args)
    except RowError as err:
        print(f"act-program-row: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
