# Python script for checking encryption passphrase is valid
import argparse
import os
import subprocess


def check_key(fileSystemName, passphrase):
    if not passphrase:
        return False
    # zfs introuvable ou non exécutable : l'erreur remonte (code de sortie non nul) au lieu
    # d'être présentée comme « passphrase invalide »
    process = subprocess.Popen(
        ['zfs', 'load-key', '-n', '--', fileSystemName],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
    )
    process.communicate(input=passphrase.encode('utf-8'))
    return process.returncode == 0


def main():
    parser = argparse.ArgumentParser(description='Check encryption key validity for ZFS Dataset')
    parser.add_argument('fileSystemName', type=str, help='fileSystemName')

    args = parser.parse_args()
    passphrase = os.environ.pop('ZFS_PASSPHRASE', '')
    if not passphrase:
        raise SystemExit("Refusé : la passphrase doit être fournie via ZFS_PASSPHRASE, jamais en argument CLI")
    is_valid = check_key(args.fileSystemName, passphrase)
    print(str(is_valid).lower())


if __name__ == '__main__':
    main()
