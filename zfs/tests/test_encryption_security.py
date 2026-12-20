"""Tests négatifs et de sécurité pour les scripts de chiffrement ZFS et la validation de noms.

Vérifie que :
1. Aucun des 4 scripts de chiffrement n'accepte une passphrase en argument CLI (argv) ;
2. Une passphrase vide ou absente sur stdin est refusée (code de sortie non nul) ;
3. La passphrase est transmise uniquement via stdin à `zfs`, jamais dans argv,
   jamais dans l'environnement, jamais dans un fichier temporaire ni dans les journaux ;
4. `--` précède le nom du dataset dans la commande `zfs` ;
5. Tous les noms hostiles (`-o`, `../`, `pool/../x`, espaces, retours à la ligne) sont
   refusés avant tout appel à `zfs` ;
6. `create-encrypted-dataset.py` force toujours `keyformat=passphrase` et `keylocation=prompt` ;
7. `encryption-key-validation.py` remonte les erreurs système (`zfs` absent) au lieu de
   répondre silencieusement `false`.
"""
import contextlib
import importlib.util
import io
import os
import subprocess
import sys
import unittest
from pathlib import Path
from unittest import mock

SCRIPTS_DIR = Path(__file__).resolve().parent.parent / "src" / "scripts"

HOSTILE_NAMES = [
    "",
    "-o",
    "-f",
    "../secret",
    "pool/../other",
    "pool/.",
    "pool/..",
    "pool/avec espace",
    "pool/avec\nretour",
    "pool/fin\n",
    "pool/avec\rretour",
    "pool/semi;colon",
    "1pool/data",
]


def _load(name: str):
    spec = importlib.util.spec_from_file_location(name.replace("-", "_"), SCRIPTS_DIR / name)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class TestEncryptionSecurity(unittest.TestCase):
    CREATE_BASE_ARGS = [
        "zfs", "atime=on", "casesensitivity=sensitive", "compression=lz4",
        "dedup=off", "dnodesize=legacy", "xattr=sa", "recordsize=128K",
        "quota=none", "readonly=off", "encryption=aes-256-gcm",
        "keyformat=passphrase", "keylocation=prompt", "tank/enc",
    ]

    def test_refus_passphrase_en_argv_et_stdin_vide(self):
        cases = [
            ("create-encrypted-dataset.py", self.CREATE_BASE_ARGS),
            ("change-encrypted-key.py", ["tank/enc"]),
            ("encryption-key-validation.py", ["tank/enc"]),
            ("unlock-encrypted-dataset.py", ["tank/enc"]),
        ]
        clean_env = {k: v for k, v in os.environ.items() if k != "ZFS_PASSPHRASE"}
        for script, base_args in cases:
            with self.subTest(script=script, mode="extra_argv"):
                r = subprocess.run(
                    [sys.executable, str(SCRIPTS_DIR / script), *base_args, "SECRET_EN_ARGV"],
                    input="SECRET_STDIN",
                    env=clean_env, capture_output=True, text=True,
                )
                self.assertNotEqual(r.returncode, 0, f"{script} doit refuser la passphrase en argv")
            with self.subTest(script=script, mode="empty_stdin"):
                r = subprocess.run(
                    [sys.executable, str(SCRIPTS_DIR / script), *base_args],
                    input="",
                    env=clean_env, capture_output=True, text=True,
                )
                self.assertNotEqual(r.returncode, 0, f"{script} doit refuser stdin vide")
                self.assertNotIn("SECRET", r.stdout + r.stderr)

    def test_passphrase_via_stdin_sans_argv_ni_tmp_ni_journal(self):
        captured = {}
        secret = b"MonSecret!42#stdin"

        class FakeProc:
            returncode = 0

            def communicate(self, input=b""):
                captured["stdin"] = input
                return b"", b""

        def fake_popen(argv, **kwargs):
            captured["argv"] = argv
            return FakeProc()

        cases = [
            ("change-encrypted-key.py", "change_key", ("tank/enc", secret)),
            ("encryption-key-validation.py", "check_key", ("tank/enc", secret)),
            ("unlock-encrypted-dataset.py", "unlock_locked_dataset", ("tank/enc", secret)),
            ("create-encrypted-dataset.py", "create_encrypted_dataset", (
                "atime=on", "casesensitivity=sensitive", "compression=lz4", "dedup=off",
                "dnodesize=auto", "xattr=sa", "recordsize=128K", "quota=none", "readonly=off",
                "encryption=aes-256-gcm", "tank/enc", secret,
            )),
        ]
        for script, fn_name, call_args in cases:
            with self.subTest(script=script):
                mod = _load(script)
                captured.clear()
                stdout, stderr = io.StringIO(), io.StringIO()
                patches = [
                    mock.patch("subprocess.Popen", side_effect=fake_popen),
                    mock.patch("tempfile.NamedTemporaryFile", side_effect=AssertionError("tmp interdit")),
                    mock.patch("tempfile.mkstemp", side_effect=AssertionError("tmp interdit")),
                ]
                if script == "create-encrypted-dataset.py":
                    patches.append(mock.patch.object(mod, "certified_profile_installed", return_value=False))
                with contextlib.ExitStack() as stack:
                    for p in patches:
                        stack.enter_context(p)
                    stack.enter_context(contextlib.redirect_stdout(stdout))
                    stack.enter_context(contextlib.redirect_stderr(stderr))
                    getattr(mod, fn_name)(*call_args)
                self.assertEqual(captured["stdin"], secret)
                self.assertFalse(any("MonSecret!42#stdin" in str(a) for a in captured["argv"]))
                self.assertIn("--", captured["argv"])
                self.assertEqual(captured["argv"][-1], "tank/enc")
                self.assertNotIn("MonSecret!42#stdin", stdout.getvalue() + stderr.getvalue())

    def test_noms_hostiles_refuses_avant_popen(self):
        secret = b"MonSecret!42"
        for hostile in HOSTILE_NAMES:
            for script, fn_name, build_args in [
                ("change-encrypted-key.py", "change_key", lambda n: (n, secret)),
                ("encryption-key-validation.py", "check_key", lambda n: (n, secret)),
                ("unlock-encrypted-dataset.py", "unlock_locked_dataset", lambda n: (n, secret)),
                ("create-encrypted-dataset.py", "create_encrypted_dataset", lambda n: (
                    "atime=on", "casesensitivity=sensitive", "compression=lz4", "dedup=off",
                    "dnodesize=auto", "xattr=sa", "recordsize=128K", "quota=none", "readonly=off",
                    "encryption=aes-256-gcm", n, secret,
                )),
            ]:
                with self.subTest(script=script, hostile=hostile):
                    mod = _load(script)
                    with contextlib.ExitStack() as stack:
                        popen = stack.enter_context(mock.patch("subprocess.Popen"))
                        if script == "create-encrypted-dataset.py":
                            stack.enter_context(mock.patch.object(mod, "certified_profile_installed", return_value=False))
                        with self.assertRaises(ValueError):
                            getattr(mod, fn_name)(*build_args(hostile))
                        popen.assert_not_called()

    def test_create_force_keyformat_passphrase_et_keylocation_prompt(self):
        mod = _load("create-encrypted-dataset.py")
        captured = {}

        class FakeProc:
            returncode = 0

            def communicate(self, input=b""):
                captured["stdin"] = input
                return b"", b""

        def fake_popen(argv, **kwargs):
            captured["argv"] = argv
            return FakeProc()

        argv = [
            "create-encrypted-dataset.py",
            "zfs", "atime=on", "casesensitivity=sensitive", "compression=lz4",
            "dedup=off", "dnodesize=auto", "xattr=sa", "recordsize=128K",
            "quota=none", "readonly=off", "encryption=aes-256-gcm",
            "keyformat=raw", "keylocation=file:///etc/shadow", "tank/enc",
        ]
        stdin = io.TextIOWrapper(io.BytesIO(b"SuperSecret99"))
        with mock.patch.object(mod, "certified_profile_installed", return_value=False), \
             mock.patch("subprocess.Popen", side_effect=fake_popen), \
             mock.patch.object(sys, "argv", argv), \
             mock.patch.object(sys, "stdin", stdin), \
             contextlib.redirect_stdout(io.StringIO()):
            mod.main()

        self.assertIn("keyformat=passphrase", captured["argv"])
        self.assertIn("keylocation=prompt", captured["argv"])
        self.assertNotIn("keyformat=raw", captured["argv"])
        self.assertNotIn("keylocation=file:///etc/shadow", captured["argv"])
        self.assertEqual(captured["stdin"], b"SuperSecret99")

    def test_validation_remonte_erreur_si_zfs_introuvable(self):
        mod = _load("encryption-key-validation.py")
        stdin = io.TextIOWrapper(io.BytesIO(b"SuperSecret99"))
        stderr = io.StringIO()
        with mock.patch("subprocess.Popen", side_effect=FileNotFoundError("zfs not found")), \
             mock.patch.object(sys, "argv", ["encryption-key-validation.py", "tank/enc"]), \
             mock.patch.object(sys, "stdin", stdin), \
             contextlib.redirect_stderr(stderr):
            with self.assertRaises(SystemExit) as cm:
                mod.main()
        self.assertNotEqual(cm.exception.code, 0)
        self.assertIn("zfs not found", stderr.getvalue())

    def test_get_snapshots_et_get_pools_refusent_noms_hostiles(self):
        snaps_mod = _load("get-snapshots.py")
        pools_mod = _load("get-pools.py")
        for hostile in HOSTILE_NAMES:
            with self.subTest(script="get-snapshots.py", hostile=hostile):
                with mock.patch("subprocess.run") as run_mock:
                    with self.assertRaises(snaps_mod.SnapshotListError):
                        snaps_mod.snapshots_from_cli(filter_dataset=hostile)
                    with self.assertRaises(snaps_mod.SnapshotListError):
                        snaps_mod.snapshots_from_cli(filter_pool=hostile)
                    run_mock.assert_not_called()
            with self.subTest(script="get-pools.py", hostile=hostile):
                with mock.patch("subprocess.run") as run_mock:
                    with self.assertRaises(ValueError):
                        pools_mod._zpool_status_cli(hostile)
                    run_mock.assert_not_called()


if __name__ == "__main__":
    unittest.main()
