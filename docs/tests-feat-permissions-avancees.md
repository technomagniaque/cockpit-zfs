# Tests et compilation de `cockpit-zfs` (`feat/permissions-avancees`)

## 1. Depuis un clone neuf

```bash
git clone -b feat/permissions-avancees https://github.com/technomagniaque/cockpit-zfs.git
cd cockpit-zfs
git submodule update --init --recursive
```

Le sous-module `houston-common` pointe vers `https://github.com/45Drives/houston-common.git`.

## 2. Tests Python (utilisateur normal et `root`)

Tests de sécurité chiffrement (Z1) et permissions/ACL/NFS :

```bash
python3 -m unittest zfs/tests/test_encryption_security.py zfs/tests/test_zfs_permissions.py
```

En utilisateur non-privilégié, les 48 tests nécessitant `root` + `setfacl` + montage `tmpfs` (et `nfs4-acl-tools` + `gcc`) sont ignorés (`skipped=48`).

Pour exécuter la suite complète en conditions réelles (recommandé avant packaging) :

```bash
sudo python3 -m unittest zfs/tests/test_encryption_security.py zfs/tests/test_zfs_permissions.py
```

## 3. Build frontend (`zfs/`)

```bash
cd zfs && yarn build
```
