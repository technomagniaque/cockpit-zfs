# Python script for changing encrypted dataset keys
import argparse
import os
import subprocess


def change_key(fileSystemName, passphrase):
    if not passphrase:
        raise ValueError("ZFS_PASSPHRASE requis (jamais en argument CLI)")
    process = subprocess.Popen(
        ['zfs', 'change-key', '--', fileSystemName],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    _stdout, stderr = process.communicate(input=passphrase.encode('utf-8'))
    if process.returncode != 0:
        raise RuntimeError(stderr.decode('utf-8', errors='replace').strip() or "zfs change-key failed")
    return True


def main():
    parser = argparse.ArgumentParser(description='Change encryption key for ZFS Dataset')
    parser.add_argument('fileSystemName', type=str, help='fileSystemName')

    args = parser.parse_args()
    passphrase = os.environ.pop('ZFS_PASSPHRASE', '')
    if not passphrase:
        raise SystemExit("Refusé : la passphrase doit être fournie via ZFS_PASSPHRASE, jamais en argument CLI")
    change_key(args.fileSystemName, passphrase)


if __name__ == '__main__':
    main()
