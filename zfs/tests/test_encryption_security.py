"""Tests négatifs et de sécurité pour les scripts de chiffrement ZFS (Z1).

Vérifie que :
1. Aucun des 4 scripts n'accepte une passphrase en argument CLI (argv) ;
2. L'absence de ZFS_PASSPHRASE est refusée ;
3. Avec ZFS_PASSPHRASE, la passphrase est envoyée sur stdin à `zfs`, retirée de
   l'environnement avant Popen, absente d'argv, et aucun fichier n'est créé dans /tmp.
"""
import importlib.util
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "src" / "scripts"


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), SCRIPTS_DIR / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestEncryptionNoArgvSecret(unittest.TestCase):
    def test_refus_passphrase_en_argv_et_sans_env(self):
        cases = [
            ("create-encrypted-dataset.py", [
                "zfs", "atime=on", "casesensitivity=sensitive", "compression=lz4",
                "dedup=off", "dnodesize=legacy", "xattr=sa", "recordsize=128K",
                "quota=none", "readonly=off", "encryption=aes-256-gcm",
                "keyformat=passphrase", "keylocation=prompt", "tank/enc",
            ]),
            ("change-encrypted-key.py", ["tank/enc"]),
            ("encryption-key-validation.py", ["tank/enc"]),
            ("unlock-encrypted-dataset.py", ["tank/enc"]),
        ]
        clean_env = {k: v for k, v in os.environ.items() if k != "ZFS_PASSPHRASE"}
        for script, base_args in cases:
            with self.subTest(script=script, mode="extra_argv"):
                r = subprocess.run(
                    [sys.executable, str(SCRIPTS_DIR / script), *base_args, "SECRET_EN_ARGV"],
                    env=clean_env, capture_output=True, text=True,
                )
                self.assertNotEqual(r.returncode, 0, f"{script} doit refuser la passphrase en argv")
            with self.subTest(script=script, mode="missing_env"):
                r = subprocess.run(
                    [sys.executable, str(SCRIPTS_DIR / script), *base_args],
                    env=clean_env, capture_output=True, text=True,
                )
                self.assertNotEqual(r.returncode, 0, f"{script} doit refuser sans ZFS_PASSPHRASE")

    def test_passphrase_via_env_vers_stdin_sans_tmp_ni_fuite_env(self):
        captured = {}

        class FakeProc:
            returncode = 0

            def communicate(self, input=b""):
                captured["stdin"] = input
                return b"ok", b""

        def fake_popen(argv, **kwargs):
            captured["argv"] = argv
            captured["env_has_secret"] = "ZFS_PASSPHRASE" in os.environ
            return FakeProc()

        for script, fn_name, call_args in [
            ("change-encrypted-key.py", "change_key", ("tank/enc", "MonSecret!42")),
            ("encryption-key-validation.py", "check_key", ("tank/enc", "MonSecret!42")),
            ("unlock-encrypted-dataset.py", "unlock_locked_dataset", ("tank/enc", "MonSecret!42")),
        ]:
            mod = _load(script)
            captured.clear()
            with mock.patch("subprocess.Popen", side_effect=fake_popen):
                with mock.patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("tmp interdit")):
                    getattr(mod, fn_name)(*call_args)
            self.assertEqual(captured["stdin"], b"MonSecret!42")
            self.assertNotIn("MonSecret!42", captured["argv"])
            self.assertIn("--", captured["argv"])

    def test_main_retire_zfs_passphrase_de_environ_avant_popen(self):
        mod = _load("unlock-encrypted-dataset.py")
        seen_env = {}

        class FakeProc:
            returncode = 0

            def communicate(self, input=b""):
                seen_env["stdin"] = input
                return b"", b""

        def fake_popen(argv, **kwargs):
            seen_env["in_environ"] = "ZFS_PASSPHRASE" in os.environ
            seen_env["argv"] = argv
            return FakeProc()

        with mock.patch.dict(os.environ, {"ZFS_PASSPHRASE": "SuperSecret99"}):
            with mock.patch.object(sys, "argv", ["unlock-encrypted-dataset.py", "tank/enc"]):
                with mock.patch("subprocess.Popen", side_effect=fake_popen):
                    mod.main()

        self.assertFalse(seen_env["in_environ"])
        self.assertEqual(seen_env["stdin"], b"SuperSecret99")
        self.assertNotIn("SuperSecret99", seen_env["argv"])


if __name__ == "__main__":
    unittest.main()
