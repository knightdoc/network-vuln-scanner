# Installation & First Test Guide

For Parrot Linux and other Debian-based Linux machines. No root/sudo is
needed to run the scanner itself — it uses ordinary TCP connections.

> ⚠️ **Authorized use only.** Only scan systems and networks you own or have
> explicit written permission to test. See
> [Safety and Authorized Use](safety-and-authorized-use.md).

## 1. Check prerequisites

You need Git and Python 3.11 or newer:

```bash
git --version
python3 --version
```

If either is missing on Parrot/Debian:

```bash
sudo apt update
sudo apt install -y git python3 python3-venv python3-pip
```

## 2. Clone the repository

```bash
cd ~
git clone https://github.com/knightdoc/network-vuln-scanner.git
cd network-vuln-scanner
```

## 3. Create a virtual environment and install

A virtual environment keeps this tool's Python packages separate from your
system Python (and avoids Debian's "externally-managed-environment" error):

```bash
python3 -m venv .venv
source .venv/bin/activate
pip install -e .
```

Your prompt should now start with `(.venv)`. You will need to run
`source .venv/bin/activate` again in each new terminal before using `netscan`
from this folder.

## 4. Verify the install

```bash
netscan --version
# Expected: netscan 0.4.0

netscan --help
```

## 5. First safe test — scan your own machine

Start a throwaway web server in one terminal:

```bash
python3 -m http.server 18080 --bind 127.0.0.1
```

In a second terminal (with the venv activated), scan localhost:

```bash
cd ~/network-vuln-scanner
source .venv/bin/activate
echo "127.0.0.1" > scope.txt
netscan scan --scope scope.txt --authorized \
    --ports 22,80,443,18080 \
    --report report.html --json report.json
```

You should see an organized terminal summary, and port `18080` should appear
as open with a "Missing HTTP security headers" finding. Press `Ctrl+C` in the
first terminal to stop the test server.

Open the report:

```bash
xdg-open report.html
```

## 6. Scan your lab network

Put **only your lab targets** in `scope.txt`, one per line. Examples:

```text
# scope.txt
192.168.1.0/24
lab-server.local
10.10.10.10-30
```

Then run a full common-ports scan:

```bash
netscan scan --scope scope.txt --authorized \
    --report lab-report.html --json lab-report.json
```

Useful options:

| Option | What it does |
| --- | --- |
| `--ports common` | 33 common ports (default) |
| `--ports 22,80,443` | Only those ports |
| `--ports 1-1024` | A port range |
| `--timeout 2` | Wait longer per connection (slow/filtered hosts) |
| `--concurrency 50` | Fewer parallel connections (gentler) |
| `--rate 50` | Max new connections per second (gentler) |
| `--max-hosts 256` | Safety cap on expanded scope size |

For fragile/IoT devices, start gentle: `--concurrency 20 --rate 20`.

## 7. Read the report

`report.html` is a single self-contained file:

1. **Executive Summary** — hosts, open ports, findings by severity, fix-first list
2. **Findings** — severity, evidence, and plain-language fix steps
3. **Host Inventory** — every host, open port, service, banner, HTTP/TLS detail
4. **Scope & Methodology** — what was scanned, how, and the limitations

`report.json` contains the same data in machine-readable form.

Treat reports as sensitive: they describe weaknesses in your network.
`scope.txt` and report files are git-ignored so they are not committed by accident.

### Optional: email posture for a domain you own

```bash
netscan scan --scope scope.txt --authorized --domain yourdomain.example \
    --report lab-report.html --json lab-report.json
```

This adds SPF, DMARC, and DKIM (common selectors) checks for that domain.
Use `--dns-server` to choose a different resolver (default `1.1.1.1`).

### Optional: track change over time (history + drift)

Add `--save-history` to store the scan in a local SQLite database
(`~/.local/share/netscan/history.db`, override with `--db`). Nothing is
stored unless you pass the flag, and the database never leaves your machine.

```bash
netscan scan --scope scope.txt --authorized --save-history \
    --report lab-report.html --json lab-report.json
netscan history          # list saved scans
netscan diff             # latest vs previous: new/fixed/regressed + drift
netscan diff --from 1 --to 3
```

The HTML report gains a "What changed since last scan" section. Treat the
history database as sensitive — it maps your network over time.

## 8. Update later

```bash
cd ~/network-vuln-scanner
git pull
source .venv/bin/activate
pip install -e .
```

## Troubleshooting

- **`netscan: command not found`** — the venv is not activated. Run
  `cd ~/network-vuln-scanner && source .venv/bin/activate`.
- **`externally-managed-environment` error from pip** — you ran pip outside
  the venv. Activate it first (step 3); do not use `--break-system-packages`.
- **`python3-venv` / `ensurepip` errors** — install it:
  `sudo apt install -y python3-venv`, then delete `.venv` and redo step 3.
- **Scan finds nothing on a host you know is up** — the host may only run
  services on ports outside the common list. Try `--ports 1-1024`, and check
  the host firewall allows connections from your scanning machine.
- **Everything shows as filtered/unknown** — a firewall is likely dropping
  packets. Confirm you are on the same lab network/VLAN and that the scope
  addresses are correct.
- **Refusing to scan without `--authorized`** — working as intended. The flag
  is your confirmation that every target in the scope is yours to test.
