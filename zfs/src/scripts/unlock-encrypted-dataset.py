# Python script for unlocking encrypted datasets
import argparse
import os
import subprocess


def unlock_locked_dataset(name, passphrase):
    if not passphrase:
        raise ValueError("ZFS_PASSPHRASE requis (jamais en argument CLI)")
    process = subprocess.Popen(
        ['zfs', 'load-key', '--', name],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdout, stderr = process.communicate(input=passphrase.encode('utf-8'))
    if process.returncode != 0:
        raise RuntimeError(f"Error: {stderr.decode('utf-8', errors='replace')}")
    print(stdout.decode('utf-8', errors='replace'))


def main():
    parser = argparse.ArgumentParser(description='Unlock encrypted ZFS Dataset')
    parser.add_argument('name', type=str, help='dataset name')

    args = parser.parse_args()
    passphrase = os.environ.pop('ZFS_PASSPHRASE', '')
    if not passphrase:
        raise SystemExit("Refusé : la passphrase doit être fournie via ZFS_PASSPHRASE, jamais en argument CLI")

    print(f"Executing unlock command on {args.name}")
    unlock_locked_dataset(args.name, passphrase)


if __name__ == '__main__':
    main()
