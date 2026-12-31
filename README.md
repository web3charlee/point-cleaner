# pointclean

**You deleted the key. The point still has it.**

A virtax point is a machine's memory and disks at one instant, and every machine started from it gets all of it: including keys the app loaded, and files it has since deleted. `pointclean` makes a new point without them, and proves it.

## What it does

Given a point, it:

1. Starts a sealed copy: copies of the point's disks, a new private network if it had one, nothing allowed out.
2. Cleans the disks. Files that hold a secret are rewritten through `vx machine fs`, then `fstrim` discards free blocks, so deleted data reads as zeros.
3. Freezes the copy and cleans its memory from the host. The guest's RAM is the `/dev/virtax-memory` mapping of its `virtax-vmm` process; each secret is overwritten in place with `*`, including copies in freed pages that no program can see. Then it captures.
4. Starts a second copy from the new point and searches it again: RAM, the raw block devices, and the point's own settings.
5. Prints a receipt that names each secret by its first characters and a fingerprint, never in full.

A new point is kept only if step 4 finds nothing. The original point and the machine it was taken of are never written to. The right VMM is found by a random tag written inside the copy, so no other machine on the host is touched.

It recognises Stripe, AWS, GitHub, Slack, Google, Anthropic and OpenAI keys and PEM private keys, and any exact values you list.

### What it cannot do

- It misses secrets in forms it does not know: encoded, encrypted, or split across memory pages that are not next to each other.
- The old point still holds the secret. Remove it, and rotate any key that was already shared.
- A program that still needs an erased key has to be given a new one.

## How to run it

On the worker of a virtax cluster, with `vx` signed in, Python 3.9 or later and root (to reach the machine's memory):

```bash
sudo -E env "PATH=$PATH" python3 -m pointclean <point-id> [--secrets FILE] [--check CMD] [--receipt FILE]
```

The demo starts an app that loads a key and deletes its key file, takes a point, and cleans it (needs `jq`):

```bash
sudo -E env "PATH=$PATH" bash demo/demo.sh
```

The machine's image needs `sh`, `find`, `grep`, `tr`, `awk`, `mount`, `mknod` and `fstrim` or `dd`.

## What is new

Everything here was built during the virtax holiday hackathon.
