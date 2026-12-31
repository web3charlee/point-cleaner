"""The whole flow against a stand-in for virtax: real processes holding real RAM, read and wiped through /proc."""

import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from pointclean import memory
from pointclean.__main__ import clean

# A pretend VMM: its "guest RAM" is a memfd named virtax-memory, like the real one.
VMM = """
import mmap, os, sys
fd = os.memfd_create("virtax-memory"); os.ftruncate(fd, 16 << 20); ram = mmap.mmap(fd, 16 << 20)
at = 4096
print("ready", flush=True)
for line in sys.stdin:
    data = bytes.fromhex(line.strip()); ram[at:at + len(data)] = data; at += len(data) + 4096
    print("ok", flush=True)
"""
KEY = b"sk_live_" + os.urandom(16).hex().encode()


class Fake:
    """The calls pointclean makes of virtax."""

    def __init__(self, folder, trims=True, settings=""):
        self.exe = os.path.join(folder, "virtax-vmm")
        os.symlink(os.path.realpath(sys.executable), self.exe)
        self.trims, self.settings = trims, settings
        self.machines, self.points, self.count = {}, {}, 0

    def boot(self, ram=(), files=None, freed=b""):
        process = subprocess.Popen([self.exe, "-c", VMM], stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        assert process.stdout.readline() == b"ready\n"
        self.count += 1
        name = f"m{self.count}"
        self.machines[name] = {"process": process, "files": dict(files or {}), "freed": freed, "ram": []}
        for data in ram:
            self.put(name, data)
        return name

    def put(self, machine, data):
        held = self.machines[machine]
        held["process"].stdin.write(data.hex().encode() + b"\n")
        held["process"].stdin.flush()
        held["process"].stdout.readline()
        held["ram"].append(data)

    def contents(self, machine):
        """The machine's RAM as it is now, one piece per thing that was put there."""
        pid = self.machines[machine]["process"].pid
        out, at = [], 4096
        low, _ = next(memory.ram(pid))
        with open(f"/proc/{pid}/mem", "rb", 0) as mem:
            for data in self.machines[machine]["ram"]:
                mem.seek(low + at)
                out.append(mem.read(len(data)))
                at += len(data) + 4096
        return out

    def capture(self, machine, name):
        held = self.machines[machine]
        point = f"p{len(self.points) + 1}"
        self.points[point] = (self.contents(machine), dict(held["files"]), held["freed"])
        return point

    def point(self, point):
        return {"id": point, "ready": True, "disks": [{"name": "boot", "disk": "d"}],
                "shape": {"devices": [{"kind": "block", "name": "boot", "disk": "d"}]},
                "inside": self.settings}

    def start_copy(self, point, network):
        ram, files, freed = self.points[point["id"]]
        return self.boot(ram, files, freed)

    def pause(self, machine): pass
    def resume(self, machine): pass
    def remove_point(self, point): del self.points[point]
    def tag(self, machine, token): self.put(machine, b"pointclean-tag-" + token.encode())

    def find(self, machine, mounts, patterns):
        rules = memory.Rules()
        return [p for p, d in self.machines[machine]["files"].items() if list(rules.matches(d))]

    def raw_count(self, machine, mount, patterns):
        held = self.machines[machine]
        everything = b"\0".join([held["freed"], *held["files"].values()])
        return len(list(memory.Rules().matches(everything)))

    def trim(self, machine, mounts):
        if self.trims:
            self.machines[machine]["freed"] = b""

    def read_file(self, machine, path): return self.machines[machine]["files"][path]
    def write_file(self, machine, path, data): self.machines[machine]["files"][path] = data
    def show(self, machine, command): return "asked"

    def destroy(self, machine):
        process = self.machines[machine]["process"]
        process.kill(); process.wait(); process.stdin.close(); process.stdout.close()


class CleanTest(unittest.TestCase):
    def setUp(self):
        self.folder = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.folder)

    def world(self, **how):
        vm = Fake(self.folder, **how)
        app = vm.boot([b"API_KEY=" + KEY, b"a freed copy " + KEY],
                      {"/srv/config": b"key = " + KEY + b"\n"}, freed=b"deleted file: " + KEY)
        self.addCleanup(vm.destroy, app)
        return vm, app, vm.capture(app, "dirty")

    def test_cleans_memory_files_and_deleted_data_and_leaves_the_original(self):
        vm, app, dirty = self.world()
        receipt = clean(vm, dirty, memory.Rules(), log=lambda _: None)
        self.assertTrue(receipt["verified"])
        self.assertEqual(list(receipt["memory"].values()), [[2, 0]])
        self.assertEqual(receipt["disk"], [2, 0])
        ram, files, freed = vm.points[receipt["clean_point"]]
        self.assertNotIn(KEY, b"".join(ram) + b"".join(files.values()) + freed)
        self.assertIn(KEY, b"".join(vm.contents(app)), "the machine that was never a copy is untouched")
        self.assertNotIn(KEY.decode(), json.dumps(receipt), "a receipt never holds the key")

    def test_no_point_is_kept_when_the_check_fails(self):
        vm, _, dirty = self.world(trims=False)
        receipt = clean(vm, dirty, memory.Rules(), log=lambda _: None)
        self.assertFalse(receipt["verified"])
        self.assertIsNone(receipt["clean_point"])
        self.assertEqual(list(vm.points), [dirty])

    def test_a_secret_in_the_machine_settings_is_reported(self):
        vm, _, dirty = self.world(settings="API_KEY=" + KEY.decode())
        receipt = clean(vm, dirty, memory.Rules(), log=lambda _: None)
        self.assertTrue(receipt["settings_hold_secrets"])
        self.assertFalse(receipt["verified"])


class RulesTest(unittest.TestCase):
    def test_blank_keeps_the_length_and_handles_private_keys_and_named_values(self):
        pem = b"-----BEGIN RSA PRIVATE KEY-----\n" + b"A" * 80 + b"\n-----END RSA PRIVATE KEY-----"
        data = b"x=" + KEY + b" pw=hunter2+(x) " + pem
        out = memory.Rules([b"hunter2+(x)"]).blank(data)
        self.assertEqual(len(out), len(data))
        for secret in (KEY, b"hunter2+(x)", b"A" * 80):
            self.assertNotIn(secret, out)


if __name__ == "__main__":
    unittest.main()
