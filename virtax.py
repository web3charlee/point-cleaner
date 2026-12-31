"""The few things pointclean asks of virtax, through the vx command."""

import json
import subprocess
import sys

# Every `vx machine exec` has its own mount namespace, so a tmpfs mounted here is gone when it ends.
_PRIVATE = 'd=/tmp/.pointclean; mkdir -p $d && mount -t tmpfs pc $d && cat > $d/p || exit 3\n'
FIND = _PRIVATE + (
    'for m in "$@"; do find "$m" -xdev -type f 2>/dev/null; done | while IFS= read -r f; do '
    'tr "\\000" "\\n" < "$f" 2>/dev/null | grep -qE -f $d/p && printf "%s\\n" "$f"; done; true'
)
# Reads the block device itself, so the data of deleted files is counted too.
RAW = _PRIVATE + (
    'dev=$(awk -v m="$1" \'$5==m {print $3}\' /proc/self/mountinfo | tail -n 1)\n'
    'mknod $d/disk b ${dev%:*} ${dev#*:} || exit 4\n'
    'sync; echo 3 > /proc/sys/vm/drop_caches\n'
    'tr "\\000" "\\n" < $d/disk | grep -oE -f $d/p | wc -l'
)
TAG = 'printf "pointclean-tag-%s" "$1" > /.pointclean-tag'
TRIM = (
    'rm -f /.pointclean-tag; sync\n'
    'for m in "$@"; do fstrim "$m" 2>/dev/null || '
    '{ dd if=/dev/zero of="$m/.pc-fill" bs=1M 2>/dev/null; sync; rm -f "$m/.pc-fill"; }; done; sync'
)


class VxError(RuntimeError):
    pass


def warn(text):
    print(f"warning: {text}", file=sys.stderr)


class Virtax:
    def __init__(self, vx="vx"):
        self.vx = vx

    def run(self, *args, stdin=b""):
        done = subprocess.run([self.vx, *args], input=stdin, capture_output=True, timeout=600)
        if done.returncode:
            why = done.stderr.decode(errors="replace").strip()[-800:]
            raise VxError(f"vx {' '.join(args[:3])}: exit {done.returncode}: {why}")
        return done.stdout

    def json(self, *args):
        return json.loads(self.run(*args))

    def quietly(self, *args):
        try:
            self.run(*args)
            return True
        except (VxError, subprocess.TimeoutExpired) as error:
            warn(error)
            return False

    # points, disks and networks
    def point(self, point):
        return self.json("point", "get", point, "--json")

    def capture(self, machine, name):
        point = self.json("machine", "capture", machine, "--name", name, "--json")["id"]
        self.run("point", "wait", point)
        return point

    def remove_point(self, point):
        self.quietly("point", "remove", point)

    def new_network(self):
        return self.json("network", "create", "--name", "pointclean-sealed", "--json")["id"]

    def remove_network(self, network):
        self.quietly("network", "remove", network)

    # machines
    def start_copy(self, point, network):
        """A machine that carries on from the point, on copies of its disks, unable to send anything out."""
        disks = {}
        for held in point["disks"]:
            disk = self.json("disk", "copy", held["disk"], "--name", "pointclean", "--json")["id"]
            self.run("disk", "wait", disk)
            disks[held["name"]] = disk
        args = ["machine", "create", disks.pop("boot"), "--point", point["id"],
                "--name", "pointclean-copy", "--json"]
        for device in point["shape"]["devices"]:
            name = device["name"]
            if device["kind"] == "net":
                args += ["--net", f"{name}={network}", "--egress", f"{name}=none"]
            elif name != "boot":
                mount = f":{device['mountAt']}" if device.get("mountAt") else ""
                args += ["--block", f"{name}={disks[name]}{mount}"]
        machine = self.json(*args)["id"]
        self.run("machine", "wait", machine, "running")
        return machine

    def pause(self, machine):
        self.run("machine", "pause", machine)
        self.run("machine", "wait", machine, "paused")

    def resume(self, machine):
        self.run("machine", "resume", machine)
        self.run("machine", "wait", machine, "running")

    def destroy(self, machine):
        try:
            self.run("machine", "resume", machine)
        except VxError:
            pass  # it was not paused
        self.quietly("machine", "stop", machine, "--force")
        self.quietly("machine", "wait", machine, "stopped")
        self.quietly("machine", "remove", machine, "--disks", "all")

    # inside a machine
    def sh(self, machine, script, *args, stdin=b""):
        return self.run("machine", "exec", "--input", "--no-terminal", "--user", "root", machine,
                        "--", "sh", "-c", script, "sh", *args, stdin=stdin)

    def tag(self, machine, token):
        self.sh(machine, TAG, token)

    def find(self, machine, mounts, patterns):
        return self.sh(machine, FIND, *mounts, stdin=patterns).decode().splitlines()

    def raw_count(self, machine, mount, patterns):
        return int(self.sh(machine, RAW, mount, stdin=patterns).split()[-1])

    def trim(self, machine, mounts):
        self.sh(machine, TRIM, *mounts)

    def read_file(self, machine, path):
        return self.run("machine", "fs", "read", machine, path)

    def write_file(self, machine, path, data):
        self.run("machine", "fs", "write", machine, path, stdin=data)

    def show(self, machine, command):
        return self.sh(machine, command).decode(errors="replace").strip()
