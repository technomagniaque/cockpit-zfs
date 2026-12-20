#!/usr/bin/env python3
import warnings
warnings.filterwarnings("ignore", category=DeprecationWarning, message=".*ABCs.*collections.*")
import json
import os
import re
import subprocess
import sys
from datetime import datetime, timezone
from typing import Optional

try:
    import libzfs
except Exception:
    libzfs = None

# Noms de pool / dataset acceptés ; jamais « - » en tête, jamais `.` ou `..`, jamais d'espace ni saut de ligne.
DATASET_RE = re.compile(r"\A[A-Za-z][A-Za-z0-9_.:-]*(?:/[A-Za-z0-9_.:-]+)*\Z")
_CLI_ENV = dict(os.environ, LC_ALL="C", LANG="C")
_SNAP_COLS = "name,guid,creation,referenced,used,clones"


class SnapshotListError(RuntimeError):
    pass


def _valid_name(name):
    return (
        isinstance(name, str)
        and bool(DATASET_RE.fullmatch(name))
        and not any(part in (".", "..") for part in name.split("/"))
    )


def basic_typed_children(children):
    for i in range(len(children)):
        children[i]['properties']['creation']['parsed'] = str(children[i]['properties']['creation']['parsed'])
        if len(children[i]['children']) >= 1:
            children[i]['children'] = basic_typed_children(children[i]['children'])
    return children


def _prop(snap, name) -> Optional[dict]:
    """
    Safely extract a ZFS property from a snapshot into an asdict()-like shape (avoiding asdict() due to crashing with large amounts of datasets):
    { "value": ..., "rawvalue": ..., "parsed": ... }
    Returns None if unavailable.
    """
    try:
        p = snap.properties.get(name)
        if p is None:
            return None
        out = {}
        if hasattr(p, "value"):
            out["value"] = str(p.value)
        if hasattr(p, "rawvalue"):
            out["rawvalue"] = str(p.rawvalue)
        if hasattr(p, "parsed"):
            out["parsed"] = str(p.parsed)
        return out
    except Exception:
        return None


def _safe_snapshot_dict(snap):
    """
    Build a safe dict for a snapshot WITHOUT calling asdict() (which would
    trigger holds lookups). Shaped to match the fields your UI expects.
    """
    name = snap.name  # "pool/dataset@snap"
    dataset = name.split("@", 1)[0] if "@" in name else name
    snap_name = name.split("@", 1)[1] if "@" in name else ""
    pool = dataset.split("/", 1)[0] if dataset else ""

    guid = _prop(snap, "guid") or {"value": ""}  # UI uses properties.guid.value
    creation = _prop(snap, "creation") or {"rawvalue": "0", "parsed": "", "value": ""}
    referenced = _prop(snap, "referenced") or {}
    used = _prop(snap, "used") or {}

    return {
        "name": name,
        "id": guid.get("value", "") or name,          # fallback to name if guid missing
        "snapshot_name": snap_name,                   # UI uses snapshot.snapshot_name
        "dataset": dataset,
        "pool": pool,
        "mountpoint": "",                             # snapshots typically not mounted
        "type": "snapshot",
        "properties": {
            "guid": guid,
            "creation": creation,
            "referenced": referenced,
            "used": used,
            # UI reads snapshot.properties.clones.parsed; keep a safe default
            "clones": {"parsed": []},
        },
        "holds": {},
    }


def _zfs_list(args):
    out = subprocess.run(
        ["zfs", "list", "-H"] + args,
        capture_output=True, text=True, check=True, env=_CLI_ENV,
    ).stdout
    return [line.split("\t") for line in out.splitlines() if line]


def _parse_int_or_raw(value):
    try:
        return int(value)
    except (ValueError, TypeError):
        return value


def snapshots_from_cli(dataset_filter=None, filter_dataset: Optional[str] = None, filter_pool: Optional[str] = None):
    """Repli CLI (`zfs list -t snapshot`) lorsque python3-libzfs est absent (Debian 13 Trixie).

    Valide les noms de pool/dataset, place `--` avant les cibles, trie par `createtxg`
    et lit aussi les clones. Les erreurs de `zfs list` remontent pour préserver l'inventaire.
    """
    for n in (filter_dataset, filter_pool):
        if n is not None and not _valid_name(n):
            raise SnapshotListError(f"nom de dataset ou de pool invalide : {n!r}")

    target = []
    if filter_dataset:
        target = ["--", filter_dataset]
    elif filter_pool:
        target = ["-r", "--", filter_pool]

    datasets = [r[0] for r in _zfs_list(["-o", "name", "-t", "filesystem,volume"] + target)]
    if dataset_filter is not None:
        z_datasets = {d: [] for d in datasets if dataset_filter(d)}
    elif filter_dataset:
        z_datasets = {d: [] for d in datasets if d == filter_dataset}
    elif filter_pool:
        z_datasets = {d: [] for d in datasets if d.split("/", 1)[0] == filter_pool}
    else:
        z_datasets = {d: [] for d in datasets}

    if not z_datasets:
        return z_datasets

    snap_target = ["-r", "-d", "1", "--", filter_dataset] if filter_dataset else target
    human = {r[0]: r for r in _zfs_list(["-o", _SNAP_COLS, "-t", "snapshot", "-s", "createtxg"] + snap_target)}
    for raw in _zfs_list(["-p", "-o", _SNAP_COLS, "-t", "snapshot", "-s", "createtxg"] + snap_target):
        if len(raw) < 5 or "@" not in raw[0]:
            continue
        name, guid, creation, referenced, used = raw[:5]
        clones_raw = raw[5] if len(raw) > 5 else "-"
        dataset, snap_name = name.split("@", 1)
        if dataset not in z_datasets:
            continue
        hv = human.get(name, raw)
        try:
            created = str(datetime.fromtimestamp(int(creation), tz=timezone.utc))
        except (ValueError, TypeError, OverflowError, OSError):
            created = creation
        clones_list = [] if clones_raw in ("-", "") else [c for c in clones_raw.split(",") if c]
        z_datasets[dataset].append({
            "name": name,
            "id": guid or name,
            "snapshot_name": snap_name,
            "dataset": dataset,
            "pool": dataset.split("/", 1)[0],
            "mountpoint": "",
            "type": "snapshot",
            "properties": {
                "guid": {"value": guid, "rawvalue": guid, "parsed": guid},
                "creation": {"value": hv[2], "rawvalue": creation, "parsed": created},
                "referenced": {"value": hv[3], "rawvalue": referenced, "parsed": _parse_int_or_raw(referenced)},
                "used": {"value": hv[4], "rawvalue": used, "parsed": _parse_int_or_raw(used)},
                "clones": {"parsed": clones_list, "value": clones_raw},
            },
            "holds": {},
        })
    return z_datasets


def get_all_snapshots():
    if libzfs is None:
        return json.dumps(snapshots_from_cli(), indent=4)
    try:
        with libzfs.ZFS() as zfs:
            z_datasets = {}
            for d in zfs.datasets:
                snaps = []
                for snap in d.snapshots:
                    try:
                        snaps.append(_safe_snapshot_dict(snap))
                    except libzfs.ZFSException:
                        # Snapshot vanished or is otherwise inaccessible; skip it
                        continue
                    except Exception:
                        # Be defensive against any unexpected property access errors
                        continue
                z_datasets[d.name] = snaps
        return json.dumps(z_datasets, indent=4)
    except Exception:
        return json.dumps(snapshots_from_cli(), indent=4)


def get_snapshots_by_dataset(dataset_name):
    if not _valid_name(dataset_name):
        raise SnapshotListError(f"nom de dataset ou de pool invalide : {dataset_name!r}")
    if libzfs is None:
        return json.dumps(snapshots_from_cli(filter_dataset=dataset_name), indent=4)
    try:
        with libzfs.ZFS() as zfs:
            z_datasets = {}
            try:
                d = zfs.get_dataset(dataset_name)
            except libzfs.ZFSException:
                return json.dumps({}, indent=4)

            snaps = []
            for snap in d.snapshots:
                try:
                    snaps.append(_safe_snapshot_dict(snap))
                except libzfs.ZFSException:
                    continue
                except Exception:
                    continue
            z_datasets[d.name] = snaps
        return json.dumps(z_datasets, indent=4)
    except Exception:
        return json.dumps(snapshots_from_cli(filter_dataset=dataset_name), indent=4)


def get_snapshots_by_pool(pool_name):
    if not _valid_name(pool_name):
        raise SnapshotListError(f"nom de dataset ou de pool invalide : {pool_name!r}")
    if libzfs is None:
        return json.dumps(snapshots_from_cli(filter_pool=pool_name), indent=4)
    try:
        with libzfs.ZFS() as zfs:
            z_datasets = {}
            for d in zfs.datasets:
                # Be defensive: d.pool may be missing in some edge cases
                if getattr(d.pool, "name", None) == pool_name:
                    snaps = []
                    for snap in d.snapshots:
                        try:
                            snaps.append(_safe_snapshot_dict(snap))
                        except libzfs.ZFSException:
                            continue
                        except Exception:
                            continue
                    z_datasets[d.name] = snaps
        return json.dumps(z_datasets, indent=4)
    except Exception:
        return json.dumps(snapshots_from_cli(filter_pool=pool_name), indent=4)


def main():
    if len(sys.argv) < 2:
        print("Usage: python3 get-snapshots.py [all | dataset:<name> | pool:<name>]")
        return

    command = sys.argv[1]

    try:
        if command == "all":
            snapshots = get_all_snapshots()
        elif command.startswith("dataset:"):
            dataset_name = command.split(":", 1)[1]
            snapshots = get_snapshots_by_dataset(dataset_name)
        elif command.startswith("pool:"):
            pool_name = command.split(":", 1)[1]
            snapshots = get_snapshots_by_pool(pool_name)
        else:
            print("Invalid command. Use 'all', 'dataset:<name>', or 'pool:<name>'.")
            return
    except SnapshotListError as e:
        print(f"get-snapshots: {e}", file=sys.stderr)
        sys.exit(1)
    except Exception as e:
        print(f"Warning: zfs CLI fallback failed: {e}", file=sys.stderr)
        print(json.dumps({"error": str(e)}))
        return

    if snapshots:
        print(snapshots)


if __name__ == '__main__':
    main()
