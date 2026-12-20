# Python script for checking encryption passphrase is valid
import argparse
import re
import subprocess
import sys

DATASET_RE = re.compile(r'\A[A-Za-z][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9_.:-]+)*\Z')


def validate_dataset_name(name):
    if not isinstance(name, str) or not DATASET_RE.fullmatch(name) or any(part in ('.', '..') for part in name.split('/')):
        raise ValueError(f"Invalid dataset name: {name!r}")


def _to_passphrase_bytes(passphrase):
    if isinstance(passphrase, str):
        return passphrase.encode('utf-8')
    if isinstance(passphrase, (bytes, bytearray)):
        return bytes(passphrase)
    return b''


def check_key(fileSystemName, passphrase_bytes):
    validate_dataset_name(fileSystemName)
    secret_bytes = _to_passphrase_bytes(passphrase_bytes)
    if not secret_bytes:
        return False
    # zfs introuvable ou non exécutable : l'erreur remonte (code de sortie non nul) au lieu
    # d'être présentée comme « passphrase invalide »
    process = subprocess.Popen(
        ['zfs', 'load-key', '-n', '--', fileSystemName],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    process.communicate(input=secret_bytes)
    return process.returncode == 0


def main():
    parser = argparse.ArgumentParser(description='Check encryption key validity for ZFS Dataset')
    parser.add_argument('fileSystemName', type=str, help='fileSystemName')

    args = parser.parse_args()
    passphrase_bytes = sys.stdin.buffer.read()

    if not passphrase_bytes:
        print("Passphrase required on stdin (never in CLI argv)", file=sys.stderr)
        sys.exit(1)

    try:
        is_valid = check_key(args.fileSystemName, passphrase_bytes)
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)

    print(str(is_valid).lower())


if __name__ == '__main__':
    main()
