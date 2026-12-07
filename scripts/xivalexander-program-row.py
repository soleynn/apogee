#!/usr/bin/env python3
"""Author the component-manifest row that runs XivAlexander beside the game.

XivAlexander's own release is pinned by sha256, and so is the opcode definition for the one game
version the row is for, taken from XivAlexander's repository at a fixed commit. The only bytes this
launcher authors are two reproducible tar.gz files for its own site to host under --host-url: its
configuration (the release's own portable init file and that opcode definition, packed, since a
placement step takes archives only), and the game-access helper (built from tools/game-access by
scripts/build-game-access.sh). The row it prints is unsigned: it is pasted into the component
manifest, which is then signed.

    python3 -I scripts/xivalexander-program-row.py build --out DIR --host-url URL --game-access EXE \\
        --game-version VER --opcode-commit SHA --opcode-sha256 HEX [--region JP] \\
        --runner NAME@VERSION [--runner ...] [--from DIR]
    python3 -I scripts/xivalexander-program-row.py selftest

`--from DIR` reads the release zip and the opcode file from DIR instead of downloading them; they are
verified against the same pins either way.

What the row encodes, each taken from XivAlexander 1.14.9.3 as shipped:
- The release is portable as unpacked: its `config.xivalexinit.json` points its configuration and
  install folders at its own folder, so everything it writes stays beside it in the prefix. It also
  writes that file back on every load, so the file is placed by the seeded configuration step, not
  with the pinned executables, whose copy of it is renamed out of the way.
- It starts as `XivAlexanderLoader64.exe --action load --quiet --disable-runas`, which loads it into
  every running `ffxiv_dx11.exe` and exits. `load` never asks before loading or offers an update (only
  the interactive mode does), `--quiet` turns its error dialogs off, and `--disable-runas` stops it
  asking for administrator rights, which wine has no use for.
- Its opcode definition is per game version, `game.<region>.<version>.json` beside it. The release
  carries one for an older version only. The row places the one for its game version, seeded: on
  start XivAlexander checks its repository for a newer copy of that file and saves it, so after
  placement the file is its own to keep current. Its executables stay pinned.
- On every load it reads that file and writes it back in full, so a write of it during the launch,
  holding a key every copy of it has, is the proof it loaded into the game. The copy the row places
  predates the launch, which is what keeps it from counting.
- Its loader injects by remote thread, which crashes it on a runner whose CreateRemoteThreadEx
  activates the caller's activation context in the new thread's TEB in the caller's own address space
  (see scripts/runner-remote-thread-patch.py). The row names a runner without that fault.
- The game withholds the right to write into its process, which under wine also hides it from the
  process list the loader searches. The row names the game-access helper, which the launcher runs
  in the game's session before the loader starts.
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

RELEASE = {
    "url": "https://github.com/Soreepeong/XivAlexander/releases/download/v1.14.9.3/XivAlexander_1_14_9_3_1bbf146.zip",
    "sha256": "c17be29dc81cf4c5a43954832a47133d4f3929688a2304ebb1525c15526de03a",
    "version": "1.14.9.3",
    "must_hold": ["XivAlexanderLoader64.exe", "XivAlexander64.dll", "config.xivalexinit.json"],
}
OPCODE_URL = "https://raw.githubusercontent.com/Soreepeong/XivAlexander/{commit}/StaticData/OpcodeDefinition/{name}"

INSTALL_DIR = "Apogee/XivAlexander"
LOADER = "XivAlexanderLoader64.exe"
INIT = "config.xivalexinit.json"
# Where the release's own copy of INIT is put, so the pinned step never holds a file the program rewrites.
INIT_SET_ASIDE = INIT + ".release"
GAME_ACCESS = "apogee-game-access.exe"
# Written by XivAlexander into every opcode file it saves, and present in every upstream copy.
LOAD_PROOF = "Server_IpRange"
# What every opcode definition must hold for the row to be worth anything.
OPCODE_KEYS = ("C2S_ActionRequest", "S2C_ActionEffect01", LOAD_PROOF)
VERSION = re.compile(r"^[0-9]{4}\.[0-9]{2}\.[0-9]{2}\.[0-9]{4}\.[0-9]{4}$")
REGION = re.compile(r"^[A-Z]{2}$")
COMMIT = re.compile(r"^[0-9a-f]{40}$")
DIGEST = re.compile(r"^[0-9a-f]{64}$")
MAX_DOWNLOAD = 64 * 1024 * 1024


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


def fetch(url: str, digest: str, local: Path | None) -> bytes:
    name = url.rsplit("/", 1)[1]
    if local is not None:
        data = (local / name).read_bytes()
    else:
        if not url.startswith("https://"):
            raise RowError(f"{url} is not https")
        with urllib.request.urlopen(url, timeout=120) as response:
            data = response.read(MAX_DOWNLOAD + 1)
        if len(data) > MAX_DOWNLOAD:
            raise RowError(f"{name} is larger than any release of it")
    if sha256(data) != digest:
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


def check_release(data: bytes) -> bytes:
    """The release's portable init file, once the release is known to hold what the row needs."""
    names = members(data, "the release")
    missing = [n for n in RELEASE["must_hold"] if n not in names]
    if missing:
        raise RowError(f"the release no longer holds {missing}: the row was written for another layout")
    with zipfile.ZipFile(io.BytesIO(data)) as archive:
        raw = archive.read(INIT)
    init = json.loads(raw.decode("utf-8-sig"))
    # Portable as unpacked: anything else would write under the Windows profile instead.
    if init.get("FixedConfigurationFolderPath") != "." or init.get("XivAlexFolderPath") != ".":
        raise RowError("the release no longer keeps its configuration beside itself")
    return raw


def opcode_name(region: str, game_version: str) -> str:
    return f"game.{region}.{game_version}.json"


def check_opcodes(data: bytes) -> None:
    try:
        table = json.loads(data.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError) as err:
        raise RowError(f"the opcode definition is not JSON: {err}") from None
    if not isinstance(table, dict):
        raise RowError("the opcode definition is not a JSON object")
    missing = [k for k in OPCODE_KEYS if k not in table]
    if missing:
        raise RowError(f"the opcode definition lacks {missing}")


def pack(files: list[tuple[str, bytes]]) -> bytes:
    """Files as a tar.gz that is identical on every run: fixed times, owner and mode, sorted names."""
    raw = io.BytesIO()
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.USTAR_FORMAT) as tar:
        for name, data in sorted(files):
            info = tarfile.TarInfo(name)
            info.size, info.mode, info.mtime = len(data), 0o644, 0
            tar.addfile(info, io.BytesIO(data))
    packed = io.BytesIO()
    with gzip.GzipFile(fileobj=packed, mode="wb", mtime=0, compresslevel=9) as gz:
        gz.write(raw.getvalue())
    return packed.getvalue()


def game_access_archive(helper: bytes) -> bytes:
    if helper[:2] != b"MZ":
        raise RowError("the game-access helper is not a Windows executable")
    return pack([(GAME_ACCESS, helper)])


def config_archive(init: bytes, opcode_file: str, opcodes: bytes) -> bytes:
    return pack([(INIT, init), (opcode_file, opcodes)])


def authored(opcodes_sha: str, access_sha: str) -> str:
    """A short, stable name for the exact bytes this launcher authors for the row."""
    return sha256((opcodes_sha + access_sha).encode())[:8]


def row(host: str, config_archive_name: str, config_sha: str, opcode_file: str, access_sha: str,
        game_version: str, runners: list[tuple[str, str]]) -> dict:
    loader = INSTALL_DIR + "/" + LOADER
    helper = INSTALL_DIR + "/" + GAME_ACCESS
    return {
        "name": "xivalexander",
        # The prefix records each step against the version, so the bytes this launcher authors are
        # part of it: a rebuilt helper or another opcode file must reinstall, not pass as installed.
        "version": f"{RELEASE['version']}+apogee-{authored(config_sha, access_sha)}",
        "tier": "best_effort",
        "note": "Loads into the game as it starts, in the game's wine session. It changes how the game "
                "times actions against the network's delay; it does not lower ping.",
        "caveats": [
            "XivAlexander is a third-party program that changes the game's network handling from "
            "inside the game, and runs with your account's access to this computer.",
            "XivAlexander and the NoClippy Dalamud plugin do the same job; run one or the other, not both.",
        ],
        "game_versions": [game_version],
        "runners": [{"name": name, "version": version} for name, version in runners],
        "steps": [
            {"name": "xivalexander-files", "reason": "XivAlexander itself, from its official release.",
             "verify": [loader, INSTALL_DIR + "/XivAlexander64.dll"],
             "ops": [{"files": {"url": RELEASE["url"], "sha256": RELEASE["sha256"],
                                "archive": {"format": "zip"}, "into": INSTALL_DIR,
                                "rename": {INIT: INIT_SET_ASIDE}}}]},
            {"name": "xivalexander-config", "seeded": True,
             "reason": "Keeps XivAlexander's settings beside it, with what it needs to know about this "
                       "game version from its repository; it keeps both current itself afterwards.",
             "verify": [INSTALL_DIR + "/" + INIT, INSTALL_DIR + "/" + opcode_file],
             "ops": [{"files": {"url": host + config_archive_name, "sha256": config_sha,
                                "archive": {"format": "tar.gz"}, "into": INSTALL_DIR}}]},
            {"name": "xivalexander-game-access",
             "reason": "The launcher's helper that gives programs beside the game access to it.",
             "verify": [helper],
             "ops": [{"files": {"url": host + "xivalexander-game-access.tar.gz", "sha256": access_sha,
                                "archive": {"format": "tar.gz"}, "into": INSTALL_DIR}}]},
        ],
        "start": {"program": loader, "args": ["--action", "load", "--quiet", "--disable-runas"],
                  "trigger": "with_game"},
        "game_access": helper,
        "evidence": {"path": INSTALL_DIR, "window_s": 120, "contains": LOAD_PROOF},
    }


def build(args) -> int:
    local = Path(args.from_dir) if args.from_dir else None
    if not args.runner:
        raise RowError("name each runner the row is validated on with --runner; a stock one crashes the loader")
    runners = parse_runners(args.runner)
    host = args.host_url if args.host_url.endswith("/") else args.host_url + "/"
    if not host.startswith("https://"):
        raise RowError("--host-url must be https")
    if not VERSION.match(args.game_version):
        raise RowError("--game-version must look like 2026.11.03.0000.0000")
    if not REGION.match(args.region):
        raise RowError("--region is two capital letters, such as JP")
    if not COMMIT.match(args.opcode_commit):
        raise RowError("--opcode-commit must be a full commit hash")
    if not DIGEST.match(args.opcode_sha256):
        raise RowError("--opcode-sha256 must be a sha256 in hex")
    access = game_access_archive(Path(args.game_access).read_bytes())
    release = fetch(RELEASE["url"], RELEASE["sha256"], local)
    init = check_release(release)
    name = opcode_name(args.region, args.game_version)
    opcodes = fetch(OPCODE_URL.format(commit=args.opcode_commit, name=name), args.opcode_sha256, local)
    check_opcodes(opcodes)
    archive_name = f"xivalexander-config-{args.game_version}.tar.gz"
    config = config_archive(init, name, opcodes)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    (out / archive_name).write_bytes(config)
    (out / "xivalexander-game-access.tar.gz").write_bytes(access)
    text = json.dumps(row(host, archive_name, sha256(config), name, sha256(access),
                          args.game_version, runners), indent=2)
    (out / "xivalexander-row.json").write_text(text + "\n")
    print(text)
    for file, data in ((archive_name, config), ("xivalexander-game-access.tar.gz", access)):
        print(f"{file} sha256 {sha256(data)} ({len(data)} bytes) -> host at {host}{file}", file=sys.stderr)
    return 0


class SelfTest(unittest.TestCase):
    @staticmethod
    def zip_of(files):
        raw = io.BytesIO()
        with zipfile.ZipFile(raw, "w") as z:
            for name, data in files.items():
                z.writestr(name, data)
        return raw.getvalue()

    PORTABLE = b'{\n\t"FixedConfigurationFolderPath": ".",\n\t"XivAlexFolderPath": "."\n}'

    def release_of(self, init=PORTABLE, drop=None):
        files = {n: b"x" for n in RELEASE["must_hold"]}
        files["config.xivalexinit.json"] = init
        files.pop(drop, None)
        return self.zip_of(files)

    def test_the_release_must_be_portable_and_whole(self):
        self.assertEqual(check_release(self.release_of()), self.PORTABLE)
        with self.assertRaises(RowError):
            check_release(self.release_of(init=b'{"FixedConfigurationFolderPath": ""}'))
        with self.assertRaises(RowError):
            check_release(self.release_of(drop=LOADER))

    def test_a_zip_member_that_leaves_its_folder_is_refused(self):
        for bad in ("../x.dll", "/abs.dll", "C:/x.dll", "a/../../x.dll"):
            with self.assertRaises(RowError, msg=bad):
                members(self.zip_of({bad: b"x"}), "t")

    def test_an_opcode_file_without_the_load_proof_is_refused(self):
        good = {k: "0x0001" for k in OPCODE_KEYS}
        check_opcodes(json.dumps(good).encode())
        for bad in (b"[]", b"not json", json.dumps({"C2S_ActionRequest": "0x1"}).encode()):
            with self.assertRaises(RowError, msg=bad):
                check_opcodes(bad)

    def test_the_config_archive_is_reproducible_and_holds_both_files(self):
        name = opcode_name("JP", "2026.11.03.0000.0000")
        self.assertEqual(name, "game.JP.2026.11.03.0000.0000.json")
        a = config_archive(self.PORTABLE, name, b"{}")
        self.assertEqual(a, config_archive(self.PORTABLE, name, b"{}"))
        with tarfile.open(fileobj=io.BytesIO(a)) as tar:
            self.assertEqual(sorted(m.name for m in tar.getmembers()), sorted([INIT, name]))
            self.assertEqual(tar.extractfile(INIT).read(), self.PORTABLE)

    def test_a_pin_mismatch_is_refused(self):
        with tempfile.TemporaryDirectory() as d:
            name = RELEASE["url"].rsplit("/", 1)[1]
            (Path(d) / name).write_bytes(b"not it")
            with self.assertRaises(RowError):
                fetch(RELEASE["url"], RELEASE["sha256"], Path(d))

    def test_the_row_starts_only_what_its_steps_place(self):
        r = row("https://example.invalid/", "o.tar.gz", "0" * 64, "game.JP.v.json", "1" * 64, "v",
                [("GE-Proton", "11-12")])
        step = {s["name"]: s for s in r["steps"]}
        self.assertEqual(r["start"]["program"], step["xivalexander-files"]["verify"][0])
        self.assertEqual(r["start"]["trigger"], "with_game")
        self.assertIn("--quiet", r["start"]["args"])
        self.assertEqual(r["game_access"], step["xivalexander-game-access"]["verify"][0])
        # XivAlexander rewrites its init and opcode files on every load: they are seeded, and the
        # pinned step sets the release's own init file aside so it never holds a file that changes.
        self.assertEqual([s["name"] for s in r["steps"] if s.get("seeded")], ["xivalexander-config"])
        self.assertIn(INSTALL_DIR + "/" + INIT, step["xivalexander-config"]["verify"])
        self.assertEqual(step["xivalexander-files"]["ops"][0]["files"]["rename"], {INIT: INIT_SET_ASIDE})
        self.assertEqual(r["evidence"]["path"], INSTALL_DIR)
        self.assertEqual(r["evidence"]["contains"], LOAD_PROOF)
        other = row("https://example.invalid/", "o.tar.gz", "2" * 64, "game.JP.v.json", "1" * 64, "v",
                    [("GE-Proton", "11-12")])
        self.assertNotEqual(r["version"], other["version"], "another config must change the version")

    def test_the_helper_archive_holds_only_an_executable(self):
        with self.assertRaises(RowError):
            game_access_archive(b"#!/bin/sh")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = parser.add_subparsers(dest="command", required=True)
    b = sub.add_parser("build")
    b.add_argument("--out", required=True)
    b.add_argument("--host-url", required=True, help="https base the two authored archives are served from")
    b.add_argument("--game-access", required=True, help="apogee-game-access.exe from scripts/build-game-access.sh")
    b.add_argument("--game-version", required=True)
    b.add_argument("--opcode-commit", required=True, help="the XivAlexander commit the opcode file is taken at")
    b.add_argument("--opcode-sha256", required=True, help="the opcode file's sha256 at that commit")
    b.add_argument("--region", default="JP", help="XivAlexander's region code; JP is the global client")
    b.add_argument("--runner", action="append",
                   help="NAME@VERSION of a runner the row is validated on; repeat for each, at least one")
    b.add_argument("--from", dest="from_dir")
    sub.add_parser("selftest")
    args = parser.parse_args()
    if args.command == "selftest":
        suite = unittest.defaultTestLoader.loadTestsFromTestCase(SelfTest)
        return 0 if unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful() else 1
    try:
        return build(args)
    except RowError as err:
        print(f"xivalexander-program-row: {err}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
