# Python script for creating an encrypted ZFS dataset
import argparse
import os
import subprocess

CERTIFIED_PROFILE = "PROFILE_ID=45D-FIPS-RL9.6-v1"


def certified_profile_installed():
    try:
        with open('/etc/45drives/fips-profile', 'r') as profile_file:
            return any(line.strip() == CERTIFIED_PROFILE for line in profile_file)
    except OSError:
        return False


def create_encrypted_dataset(atime, case, compress, dedup, dnode, xattr, record, readonly, quota, encryption, keyformat, keylocation, path, passphrase):
    if certified_profile_installed():
        raise RuntimeError(
            'Native ZFS encryption is disabled in 45D-FIPS-RL9.6-v1; '
            'use LUKS/dm-crypt beneath the ZFS pool.'
        )
    if not passphrase:
        raise ValueError("ZFS_PASSPHRASE requis (jamais en argument CLI)")

    process = subprocess.Popen(
        [
            'zfs', 'create',
            '-o', atime,
            '-o', case,
            '-o', compress,
            '-o', dedup,
            '-o', dnode,
            '-o', xattr,
            '-o', record,
            '-o', quota,
            '-o', readonly,
            '-o', encryption,
            '-o', keyformat,
            '-o', keylocation,
            '--', path,
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    stdout, stderr = process.communicate(input=passphrase.encode('utf-8'))
    if process.returncode != 0:
        raise RuntimeError(f"Error: {stderr.decode('utf-8', errors='replace')}")
    print(stdout.decode('utf-8', errors='replace'))


def main():
    parser = argparse.ArgumentParser(description='Create and encrypt a ZFS Dataset')
    parser.add_argument('cmdString', type=str, help='zfs create')
    parser.add_argument('atime', type=str, help='access time')
    parser.add_argument('case', type=str, help='case sensitivity')
    parser.add_argument('compress', type=str, help='compression')
    parser.add_argument('dedup', type=str, help='deduplication')
    parser.add_argument('dnode', type=str, help='dnode size')
    parser.add_argument('xattr', type=str, help='extended attributes')
    parser.add_argument('record', type=str, help='record size')
    parser.add_argument('quota', type=str, help='quota')
    parser.add_argument('readonly', type=str, help='read only')
    parser.add_argument('encryption', type=str, help='encryption')
    parser.add_argument('keyformat', type=str, help='keyformat')
    parser.add_argument('keylocation', type=str, help='keylocation')
    parser.add_argument('path', type=str, help='path')

    args = parser.parse_args()
    passphrase = os.environ.pop('ZFS_PASSPHRASE', '')
    if not passphrase:
        raise SystemExit("Refusé : la passphrase doit être fournie via ZFS_PASSPHRASE, jamais en argument CLI")

    print(
        f"Executing command: {args.cmdString} create {args.atime} {args.case} {args.compress} "
        f"{args.dedup} {args.dnode} {args.xattr} {args.record} {args.quota} {args.readonly} "
        f"{args.encryption} {args.keyformat} {args.keylocation} {args.path}"
    )
    create_encrypted_dataset(
        args.atime, args.case, args.compress, args.dedup, args.dnode, args.xattr,
        args.record, args.quota, args.readonly, args.encryption, args.keyformat,
        args.keylocation, args.path, passphrase,
    )


if __name__ == '__main__':
    main()
