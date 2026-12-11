# Benchmark scripts

The scripts that produce the tables in [docs/Benchmarks.md](../../docs/Benchmarks.md). The method (rows in
turn, versions alternating by round, a restart per ezvpn run, the path checked before and after) is
described there; this is how to run it.

## The rig

The machines and their addresses are not in this repo. The scripts read them from a rig directory:
`$EZVPN_BENCH_RIG`, by default `../devtools/bench/ezvpn` next to this repo (`$DEVTOOLS_DIR` overrides
`../devtools`). It holds:

- `rig.env`: `SERVER_HOST`, `SERVER_IP`, `CLIENT_HOST`, `SERVER_TS_IP` (the server's Tailscale address),
  `MAC_HOST`, `WIN_HOST`, `ROUTER_PUBLIC_IP` (kept off the macOS and Windows clients' direct paths), and
  optionally `LINUX_DIR`, the staging directory on the Linux machines, and `MAC_METAL_HOST`, the Mac that hosts
  the macOS VM, for the optional `mac-host` column.
- `heavy-jobs.txt` (optional): scheduled jobs on the machines' host that no run may overlap.
- `host-check.sh` (optional): printed at the start of each round, such as the host's load.

Results go to `$EZVPN_BENCH_WORK/results`, by default `target/bench/results`.

## Staging

Build each version as a release binary on its own OS and name it `ezvpn-<label>` (`ezvpn-<label>.exe` on
Windows); the labels are what the scripts take. Then:

| Where | Directory | Files |
|---|---|---|
| server | `LINUX_DIR` | the binaries, a `vpn_server-<label>.toml` for each (network `10.77.0.0/24`) and the key files it names |
| Linux client | `LINUX_DIR` | the binaries, a `client-<label>.args` for each and the key file it names, `cli.sh` |
| Mac | `~/codes/staging-area/ezvpn-bench` | the binaries, a `client-<label>.args` for each and the key file it names, `mb.sh` |
| host Mac (optional) | `~/codes/staging-area/ezvpn-bench` | the same as the Mac's |
| Windows | `C:\ci-workspaces\ezvpn-bench\run` | the binaries, a `client-<label>.args` for each and the key file it names, `wb.ps1`, `iperf3.exe`, `wintun.dll` |

Each version has its own server config and client flags, since two versions need not share a key format.
`client-<label>.args` holds the flags that name the server and the client's key, one word per line, with the key
file's path relative to the directory: `-n`, the server's id, `--auth-key-file`, the key file, and from v0.0.79
`--server-fingerprint` and the fingerprint. The server and the Linux client also need `iperf3`, `jq` and
`nstat`, the Mac a `macsandbox` tmux session, and Tailscale must be up for its rows. The host Mac needs `iperf3`
and `sudo` without a password prompt for the run (a temporary `NOPASSWD` rule, removed after); it is driven
straight over ssh, not through tmux, and has no Tailscale row.

## Running

```bash
# a column takes about 25 minutes for ten rounds; run it detached
setsid nohup scripts/bench/columns.sh linux v0.0.75 v0.0.76 10 > target/bench/results/columns.out 2>&1 < /dev/null &
setsid nohup scripts/bench/columns.sh clients v0.0.75 v0.0.76 10 >> target/bench/results/columns.out 2>&1 < /dev/null &

uv run --python 3.13 scripts/bench/sum.py v0.0.75 v0.0.76 linux-default linux-offload mac win

# optional: the macOS VM's host Mac, against the same server
scripts/bench/columns.sh mac-host v0.0.75 v0.0.76 3
uv run --python 3.13 scripts/bench/sum.py v0.0.75 v0.0.76 mac-host
```

Give the same label twice to measure one version alone, with the no-tunnel and Tailscale rows beside it:
a quick check of a version against the numbers already in the doc, when nothing in it changes how a packet
is carried.

Run the Linux and client columns one after the other, not together: both use the same server. Progress is
in `<column>.log`, one JSON line per run in `<column>.jsonl`. A run whose path was not direct to the server,
before and after, is discarded and taken again.

| | |
|---|---|
| `columns.sh` | the columns, and the Linux pair's `tx-udp-segmentation` setting for each |
| `full.py` | the driver: rounds, rows, server restarts, server-side counters, path checks |
| `cli.sh`, `mb.sh`, `wb.ps1` (with `win-run.ps1`) | one run on the Linux, macOS and Windows client |
| `sum.py` | medians, ranges, per-round comparisons and checks, from the results |
| `rig.sh`, `rig.py` | load the rig |
