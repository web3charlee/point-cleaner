"""pointclean: make a copy of a virtax point that does not hold its secrets, and prove it."""

import argparse
import collections
import json
import secrets
import sys

from . import memory
from .virtax import Virtax


def start(vm, point, network, copies):
    """A copy of the point, and the one VMM process on this host that is running it."""
    machine = vm.start_copy(point, network)
    copies.append(machine)
    token = secrets.token_hex(8)
    vm.tag(machine, token)
    owners = [p for p in memory.vmm_pids() if memory.contains(p, b"pointclean-tag-" + token.encode())]
    if len(owners) != 1:
        raise RuntimeError(f"expected one VMM to hold the copy's tag, found {len(owners)}")
    return machine, owners[0]


def clean(vm, point_id, rules, name="clean", check=None, log=print):
    point = vm.point(point_id)
    if not point.get("ready"):
        raise RuntimeError(f"point {point_id} is not ready")
    devices = point["shape"]["devices"]
    mounts = ["/"] + [d["mountAt"] for d in devices
                      if d["kind"] == "block" and d["name"] != "boot" and d.get("mountAt")]
    network = vm.new_network() if any(d["kind"] == "net" for d in devices) else None
    copies, made, verified = [], None, False
    try:
        log("1/4 starting a sealed copy of the point")
        copy, pid = start(vm, point, network, copies)
        vm.pause(copy)
        before = memory.scan(pid, rules)
        vm.resume(copy)
        disk_before = sum(vm.raw_count(copy, m, rules.grep) for m in mounts)

        log("2/4 cleaning its disks, deleted files included")
        files = vm.find(copy, mounts, rules.grep)
        for path in files:
            data = vm.read_file(copy, path)
            if rules.blank(data) != data:
                vm.write_file(copy, path, rules.blank(data))
        vm.trim(copy, mounts)

        log("3/4 cleaning its memory while it is frozen, then capturing")
        vm.pause(copy)
        memory.wipe(pid, memory.scan(pid, rules))
        made = vm.capture(copy, name)

        log("4/4 starting a fresh copy of the new point to check it")
        fresh, fresh_pid = start(vm, point=vm.point(made), network=network, copies=copies)
        vm.pause(fresh)
        after = memory.scan(fresh_pid, rules)
        vm.resume(fresh)
        disk_after = sum(vm.raw_count(fresh, m, rules.grep) for m in mounts)
        settings = list(rules.matches(json.dumps(vm.point(made)).encode()))
        shown = vm.show(fresh, check) if check else None
        verified = not after and not disk_after and not settings

        counts = collections.Counter(memory.label(kind, value) for _, value, kind in before)
        remaining = collections.Counter(memory.label(kind, value) for _, value, kind in after)
        return {
            "dirty_point": point_id,
            "clean_point": made if verified else None,
            "verified": verified,
            "memory": {key: [n, remaining.pop(key, 0)] for key, n in counts.items()}
                      | {key: [0, n] for key, n in remaining.items()},
            "disk": [disk_before, disk_after],
            "files_cleaned": files,
            "settings_hold_secrets": bool(settings),
            "check": shown,
        }
    finally:
        if made and not verified:
            vm.remove_point(made)  # never leave a point that only looks clean
        for machine in copies:
            vm.destroy(machine)
        if network:
            vm.remove_network(network)


def show(receipt):
    print("\n=== pointclean receipt ===")
    print(f"point with secrets : {receipt['dirty_point']}")
    print(f"clean point        : {receipt['clean_point'] or 'NONE, the check failed'}")
    print("copies in memory (before -> after):")
    for name, (before, after) in receipt["memory"].items() or []:
        print(f"  {name}: {before} -> {after}")
    if not receipt["memory"]:
        print("  none found")
    print("copies on raw disk : {} -> {}".format(*receipt["disk"]))
    print(f"files cleaned      : {', '.join(receipt['files_cleaned']) or 'none'}")
    if receipt["settings_hold_secrets"]:
        print("machine settings   : STILL HOLD A SECRET (given with --env or in the command)")
    if receipt["check"] is not None:
        print(f"asked the clean copy:\n{receipt['check']}")
    if receipt["verified"]:
        print("RESULT: CLEAN. Now remove the old point, and rotate any key that was already shared.")
    else:
        print("RESULT: NOT CLEAN. No new point was kept.")


def main(argv=None):
    ap = argparse.ArgumentParser(prog="pointclean", description=__doc__)
    ap.add_argument("point", help="the point to clean")
    ap.add_argument("--secrets", metavar="FILE", help="exact values to remove, one per line")
    ap.add_argument("--name", default="clean", help="name of the new point")
    ap.add_argument("--check", metavar="CMD", help="command to run in the clean copy and show")
    ap.add_argument("--receipt", metavar="FILE", help="also save the receipt as JSON")
    args = ap.parse_args(argv)
    known = []
    if args.secrets:
        with open(args.secrets, "rb") as f:
            known = [line.strip() for line in f if line.strip()]
    receipt = clean(Virtax(), args.point, memory.Rules(known), args.name, args.check)
    show(receipt)
    if args.receipt:
        with open(args.receipt, "w") as f:
            json.dump(receipt, f, indent=2)
    return 0 if receipt["verified"] else 1


if __name__ == "__main__":
    sys.exit(main())
