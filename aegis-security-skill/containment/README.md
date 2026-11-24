# AegisKernel container layer

This directory is the **second** layer. `scripts/aegis_core.py` decides whether a
command may run; the files here decide what the command can still do once it runs.

```
containment/
├── Dockerfile            # non-root, read-only rootfs, no network, cap-drop ALL
├── nsjail.cfg            # same posture without Docker (namespaces + seccomp)
├── run_in_container.py   # builds the argv for either one, dry-run by default
└── README.md
```

## Why a second layer exists

The admission filter parses commands in-process. That is enough when the code
being executed is your own tool code and the risk is a hijacked tool call. It is
not enough when the model can get an interpreter to do something the filter never
saw — `ctypes`, a compiled helper, a race between check and exec, or an allowed
binary with an unexpected flag. Those are below the filter's layer.

| Threat | Admission filter | Container / nsjail |
|---|---|---|
| `cat ../../.env` in a tool argument | blocked | would also be unreadable (not mounted) |
| split/obfuscated flags, base64 pipes | blocked (argv, no shell) | n/a |
| allowed binary escapes its own sandbox | **not caught** | caught |
| `ctypes` / raw syscall from Python | **not caught** | seccomp + dropped caps |
| reading the host home directory | blocked lexically | not mounted |
| writing a 4 GB file, fork bomb | partially (rm/force only) | rlimits + pids limit |
| network egress from an allowed binary | only for known network binaries | no interface |

Neither layer alone is the product. The filter is the cheap per-call gate; the
container is the boundary that survives being wrong.

## Honest status

- **Verified here:** `run_in_container.py` argv construction (`--print-docker`,
  `--print-nsjail`) and its refusal paths. That is a quoting/flag check, run by
  `scripts/verify_sandbox.py`.
- **Not verified here:** any container actually starting. This was developed on
  Windows 11 with no Docker daemon and no `nsjail`, so the Dockerfile and the
  nsjail profile are **unexecuted artifacts**. Treat them as a starting point and
  run them on a Linux host before quoting them to anyone.

## Docker

```bash
# build once, from the repo root
docker build -f containment/Dockerfile -t aegis-agent .

# workspace mounted read-only, one writable scratch dir, no network
docker run --rm -i \
  --network none \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=64m \
  --cap-drop ALL --security-opt no-new-privileges \
  --pids-limit 128 --memory 512m --cpus 1 \
  -v "$PWD:/work:ro" -v "$PWD/build:/work/build:rw" \
  aegis-agent --check --cmd "cat ../../.env"
```

The image entrypoint already runs `scripts/guard_tool.py --root /work`, so the
filter runs *inside* the container as well. Two layers, one command.

## nsjail

```bash
nsjail --config containment/nsjail.cfg -- /usr/bin/python3 \
  /opt/aegis/scripts/guard_tool.py --root /work --cmd "git status"
```

`nsjail.cfg` keeps `clone_newnet` on (no interface), binds the workspace
read-only, gives `/tmp` a bounded tmpfs, and sets `rlimit_as`/`rlimit_nproc`.

## Generating the command instead of hand-writing it

```bash
python containment/run_in_container.py --print-docker --root . --cmd "git status"
python containment/run_in_container.py --print-nsjail --root . --allow-write ./build --cmd "rm ./build/out.txt"
python containment/run_in_container.py --run --root . --cmd "git status"   # needs docker on PATH
```

`--print-*` never touches the daemon; `--run` execs it as an argv list (no shell).
If the runtime is missing it exits `2` with an explicit message instead of silently
running the command uncontained.
