# Python script for unlocking encrypted datasets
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
        passphrase_bytes = passphrase.encode('utf-8')
    elif isinstance(passphrase, (bytes, bytearray)):
        passphrase_bytes = bytes(passphrase)
    else:
        passphrase_bytes = b''
    if not passphrase_bytes:
        raise ValueError("Passphrase required on stdin (never in CLI argv)")
    return passphrase_bytes


def unlock_locked_dataset(name, passphrase_bytes):
    validate_dataset_name(name)
    secret_bytes = _to_passphrase_bytes(passphrase_bytes)
    process = subprocess.Popen(
        ['zfs', 'load-key', '--', name],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )

    stdout, stderr = process.communicate(input=secret_bytes)

    if process.returncode != 0:
        err_msg = stderr.decode('utf-8', errors='replace').strip() or f"zfs load-key failed with exit code {process.returncode}"
        print(err_msg, file=sys.stderr)
        sys.exit(process.returncode)

    if stdout:
        print(stdout.decode('utf-8', errors='replace'))


def main():
    parser = argparse.ArgumentParser(description='Unlock encrypted ZFS Dataset')
    parser.add_argument('name', type=str, help='dataset name')

    args = parser.parse_args()
    passphrase_bytes = sys.stdin.buffer.read()

    try:
        unlock_locked_dataset(args.name, passphrase_bytes)
    except Exception as e:
        print(str(e), file=sys.stderr)
        sys.exit(1)


if __name__ == '__main__':
    main()
