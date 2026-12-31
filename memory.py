"""Find and blank secrets, in bytes and in the RAM of a running virtax machine seen from its host."""

import hashlib
import re

# name, expression for Python, expression for grep -E (line by line)
_PRIVATE = r"-----BEGIN [A-Z ]{0,30}PRIVATE KEY-----"
PATTERNS = [
    ("stripe key", r"(?:sk|rk)_live_[0-9A-Za-z]{16,99}", r"(sk|rk)_live_[0-9A-Za-z]{16,99}"),
    ("aws access key", r"AKIA[0-9A-Z]{16}", r"AKIA[0-9A-Z]{16}"),
    ("github token", r"gh[pousr]_[0-9A-Za-z]{36,99}", r"gh[pousr]_[0-9A-Za-z]{36,99}"),
    ("slack token", r"xox[abprs]-[0-9A-Za-z-]{10,99}", r"xox[abprs]-[0-9A-Za-z-]{10,99}"),
    ("google api key", r"AIza[0-9A-Za-z_-]{35}", r"AIza[0-9A-Za-z_-]{35}"),
    ("anthropic or openai key", r"sk-(?:ant|proj)-[0-9A-Za-z_-]{20,200}",
     r"sk-(ant|proj)-[0-9A-Za-z_-]{20,200}"),
    ("private key", _PRIVATE + r"[\s\S]{40,4000}?-----END [A-Z ]{0,30}PRIVATE KEY-----", _PRIVATE),
]
GUEST_RAM = ("/dev/virtax-memory", "/memfd:virtax-memory")
STEP, OVERLAP = 1 << 22, 8192


class Rules:
    """What counts as a secret: the built-in shapes, and any values the caller names."""

    def __init__(self, known=()):
        self.rules = [("given secret", re.compile(re.escape(value))) for value in known]
        self.rules += [(name, re.compile(py.encode())) for name, py, _ in PATTERNS]
        escaped = [re.sub(r"([.\[\](){}*+?^$|\\])", r"\\\1", value.decode()) for value in known]
        self.grep = ("\n".join(escaped + [line for _, _, line in PATTERNS]) + "\n").encode()

    def matches(self, data):
        """Non-overlapping (start, end, name), in order."""
        found = sorted(
            ((m.start(), m.end(), name) for name, rx in self.rules for m in rx.finditer(data)),
            key=lambda hit: (hit[0], -hit[1]),
        )
        end = 0
        for start, stop, name in found:
            if start >= end:
                end = stop
                yield start, stop, name

    def blank(self, data):
        """The same bytes with every secret overwritten, at the same length."""
        out = bytearray(data)
        for start, end, _ in self.matches(data):
            out[start:end] = b"*" * (end - start)
        return bytes(out)


def label(name, value):
    """How a receipt names a secret without printing it."""
    preview = value[:4].decode(errors="replace")
    return f"{name} {preview}... [{hashlib.sha256(value).hexdigest()[:8]}]"


def vmm_pids():
    import glob

    pids = []
    for path in glob.glob("/proc/[0-9]*/cmdline"):
        try:
            with open(path, "rb") as f:
                if b"virtax-vmm" in f.read().split(b"\0")[0]:
                    pids.append(int(path.split("/")[2]))
        except OSError:
            pass
    return pids


def ram(pid):
    """The mappings of a VMM that are its guest's RAM."""
    with open(f"/proc/{pid}/maps") as maps:
        for line in maps:
            part = line.split(maxsplit=5)
            if len(part) == 6 and part[5].startswith(GUEST_RAM) and "r" in part[1]:
                low, high = part[0].split("-")
                yield int(low, 16), int(high, 16)


def _chunks(pid):
    with open(f"/proc/{pid}/mem", "rb", 0) as mem:
        for low, high in ram(pid):
            for at in range(low, high, STEP):
                mem.seek(at)
                yield at, mem.read(min(STEP + OVERLAP, high - at))


def contains(pid, needle):
    try:
        return any(needle in data for _, data in _chunks(pid))
    except OSError:
        return False


def scan(pid, rules):
    """Every secret in the guest's RAM, as (address, value, name)."""
    hits = []
    for at, data in _chunks(pid):
        for start, end, name in rules.matches(data):
            if start < STEP:
                hits.append((at + start, data[start:end], name))
    return hits


def wipe(pid, hits):
    with open(f"/proc/{pid}/mem", "r+b", 0) as mem:
        for address, value, _ in hits:
            mem.seek(address)
            mem.write(b"*" * len(value))
