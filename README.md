# DNS Validator

Maintains a list of IPv4 DNS servers by verifying them against trusted baseline resolvers and ensuring accurate, non-poisoned responses.

[![Python 3.8+](https://img.shields.io/badge/python-3.8%2B-green.svg)](https://www.python.org/) [![License](https://img.shields.io/badge/license-GPL3-_red.svg)](https://www.gnu.org/licenses/gpl-3.0.en.html)
[![Twitter](https://img.shields.io/badge/twitter-@vortexau-blue.svg)](https://twitter.com/vortexau)
[![Twitter](https://img.shields.io/badge/twitter-@codingo__-blue.svg)](https://twitter.com/codingo_)

![DNSValidator](https://github.com/vortexau/dnsvalidator/blob/master/.github/dnsvalidator.png)

## What it does

DNSValidator validates candidate DNS resolvers by comparing their behavior against trusted baseline resolvers. A candidate is accepted only when it passes all checks:

- **Baseline sanity checks**: each healthy baseline must resolve configured positive domains and return `NXDOMAIN` for the configured NXDOMAIN probe (`<query>.<rootdomain>`).
- **Baseline availability**: validation continues when some baselines fail (REFUSED/timeout/SERVFAIL/network errors), as long as at least the configured minimum number of independent healthy baselines remain (default: **2**).
- **Poisoning checks**: candidate resolvers must return `NXDOMAIN` for random subdomains of known poisoning-check domains.
- **Target NXDOMAIN check**: candidate resolvers must return `NXDOMAIN` for a random subdomain of the target root domain.
- **Positive answer validation**: candidate resolvers must return an answer set that matches a trusted baseline-observed answer set for the root domain. **Order is ignored** and legitimate baseline answer variation is accepted (any healthy baseline-observed set is allowed).

The tool fails safely with a non-zero exit code if a reliable baseline cannot be established.

## Installation (pipx, Ubuntu 24.04 / Python 3.12)

This repository (`MEl-Deeb/dnsvalidator`) is a customized fork of the original
upstream project (`vortexau/dnsvalidator`). The commands below install **this
customized 0.2.0 version**. To install the unmodified original instead, see
[Upstream project](#upstream-project).

```bash
# 1. Install pipx and a usable venv backend
sudo apt update
sudo apt install -y pipx python3-venv
pipx ensurepath
# open a new shell (or `source ~/.bashrc`) so ~/.local/bin is on PATH

# 2a. Install this customized version directly from git
python3 -m pipx install "git+https://github.com/MEl-Deeb/dnsvalidator.git"

# 2b. Or pin to an exact commit (recommended for reproducible deployments)
python3 -m pipx install --force \
  "git+https://github.com/MEl-Deeb/dnsvalidator.git@<commit-sha>"

# 2c. Or install from a local clone (development / review)
git clone https://github.com/MEl-Deeb/dnsvalidator.git
cd dnsvalidator
python3 -m pipx install . --force
```

Verify the isolated install:

```bash
python3 --version              # expect 3.12.x
dnsvalidator --version         # expect 0.2.0
dnsvalidator --help
python3 -c "import dnsvalidator, sys; print(dnsvalidator.__file__)"
pipx list                      # dnsvalidator 0.2.0, apps: dnsvalidator
```

Rollback / uninstall:

```bash
python3 -m pipx uninstall dnsvalidator
# then reinstall the verified 0.1 revision. That commit is part of this
# repository's own history, so pin it here (it does not exist upstream):
python3 -m pipx install \
  "git+https://github.com/MEl-Deeb/dnsvalidator.git@299554f7776d89c9971679d3460b137dbcd39941"
```

To roll back to an earlier commit of *this* customized repository, reinstall it
with that commit SHA in place of `<commit-sha>`.

To install the original unmodified upstream project instead, use the commands
under [Upstream project](#upstream-project).

> Note: the Ubuntu 24.04 / pipx / Python 3.12 steps above are provided as the
> deployment procedure. They were **not** executed as part of this review; only
> Windows/Python 3.12 build, wheel install, and unit tests were run locally.

## Upstream project

The original unmodified DNSValidator lives at
<https://github.com/vortexau/dnsvalidator>. To install the original upstream
release rather than this customized version:

```bash
python3 -m pipx install "git+https://github.com/vortexau/dnsvalidator.git"
```

Changes in this customized repository are listed under
[License and attribution](#license-and-attribution).

## Usage

| Argument | Description |
|---|---|
| `-t` | Specify a target DNS server to verify. |
| `-tL` | Specify a list of targets or a URL to a list of targets (default: public-dns.info nameservers list). |
| `-e` | Specify a target exclusion. |
| `-eL` | Specify a list of targets or a URL to a list of targets to exclude. |
| `-r` | Root domain to compare against (default: `iana.org`). Should be stable and not geo-personalized. |
| `-q` | NXDOMAIN probe label prepended to root domain (default: `dnsvalidator`). |
| `-threads` | Maximum worker threads (default: `5`). |
| `-timeout` | Overall command timeout in seconds (default: `600`). |
| `-o`, `--output` | Write accepted resolvers to file (atomic write; existing file preserved on failure/interruption). |
| `--no-color` | Disable colored terminal output. |
| `--silent` | Print only accepted resolvers. |
| `-v`, `--verbose` | Verbose terminal output. |
| `--baseline`, `--baselines` | Trusted baseline resolver IPv4 address. Repeat or use commas. Default: `1.1.1.1,8.8.8.8,9.9.9.9`. |
| `--positive-baseline`, `--positive-baselines` | Domain(s) that must resolve on healthy baselines. Repeat or use commas. Default: the `-r` root domain. |
| `--nxdomain-check`, `--nxdomain-checks` | Root domains used for random-subdomain NXDOMAIN poisoning checks. Repeat or use commas. Default: built-in list. |
| `--min-baselines` | Minimum healthy independent baseline providers required (default: `2`). |
| `--resolver-timeout` | Per-DNS query timeout seconds (default: `5.0`). |
| `--resolver-lifetime` | Per-DNS resolution lifetime seconds (default: `10.0`). |
| `--version` | Print the version and exit. |

## Exit codes

- `0`: validation completed successfully with at least one accepted resolver
- `1`: validation completed but no valid servers were discovered
- `2`: baseline initialization failed / fatal runtime error
- `3`: invalid input or argument error (including argparse usage errors)
- `124`: overall timeout reached (`-timeout`)
- `130`: interrupted by user (SIGINT / SIGTERM / Windows SIGBREAK)

## Examples

### Existing compatible commands

```bash
dnsvalidator -tL https://public-dns.info/nameservers.txt -threads 20 -o resolvers.txt
dnsvalidator -tL resolvers.txt -threads 20 -o validated.txt
dnsvalidator -t 1.1.1.1 -r iana.org -threads 1 -timeout 30
```

### Configurable trusted baselines

```bash
# Use custom baselines (repeatable or comma-separated)
dnsvalidator -tL resolvers.txt -threads 20 -o validated.txt \
  --baseline 1.1.1.1 --baseline 8.8.8.8 --baseline 9.9.9.9

# Same, comma-separated
dnsvalidator -tL resolvers.txt --baselines 1.1.1.1,8.8.8.8,9.9.9.9 -o validated.txt

# Require at least 3 healthy baseline providers
dnsvalidator -tL resolvers.txt --min-baselines 3 -o validated.txt
```

### Tuning DNS checks

```bash
dnsvalidator -tL resolvers.txt -r iana.org \
  --positive-baseline iana.org \
  --nxdomain-check facebook.com --nxdomain-check paypal.com \
  --resolver-timeout 5 --resolver-lifetime 10 \
  -threads 20 -o validated.txt
```

## Docker

Build:

```bash
docker build -t dnsvalidator .
```

Run:

```bash
docker run -v $(pwd):/dnsvalidator/output -t dnsvalidator \
  -tL https://public-dns.info/nameservers.txt -threads 20 -o /dnsvalidator/output/resolvers.txt
```

## Validation decisions and safety notes

- **Baseline trust model**: baselines are operator-configurable. The default remains `1.1.1.1, 8.8.8.8, 9.9.9.9` for backward compatibility. If a baseline is unavailable (e.g., REFUSED, timeout, SERVFAIL/NoNameservers), it is excluded and validation continues only when `--min-baselines` healthy independent *provider groups* remain. Provider-group counting is a conservative best-effort mapping for known public providers (e.g., Cloudflare/Google/Quad9/OpenDNS known IPs); unrecognized/custom IPv4 baselines are counted as separate groups by IP. This is not a guarantee of organizational independence.
- **Conservative baseline checks**: each healthy baseline must resolve configured positive domains and return NXDOMAIN for the configured NXDOMAIN probe. Baselines may legitimately observe different answer sets; candidate answers are accepted if they match any healthy baseline-observed answer set for the root domain.
- **Answer comparison**: comparisons use normalized DNS record sets (order-insensitive, deduplicated, normalized textual form). Legitimate variation is allowed when it matches any healthy baseline-observed answer set.
- **Poisoning/NXDOMAIN**: candidates failing poisoning checks or NXDOMAIN expectations are rejected. Unexpected errors during these checks reject the candidate (fail closed), not pass it.
- **Output safety**: when `-o` is used, accepted resolvers are written to a temporary file in the same directory and atomically moved into place (`os.replace`) only after successful completion with at least one accepted resolver. On baseline failure, invalid input, interruption, overall timeout, fatal errors, or zero accepted resolvers, the existing output file is preserved and temporary files are cleaned up. If the final atomic replace fails (permissions, disk full), the temp file is removed and the run exits `2` rather than reporting success with a missing output file.
- **Compatibility note (intentional change)**: previous behavior could append to output files during runs; current behavior replaces the output file atomically on success to avoid partial/corrupted output.
- **Root domain choice**: the default is `iana.org`. It must be a zone that answers `NXDOMAIN` for random subdomains. `example.com`, `example.org` and `example.net` are RFC 2606 reserved zones that answer `NOERROR/NODATA` instead, so they fail the baseline probe and cannot be used as `-r` values.
- **Scope**: IPv4 resolvers only (`ipaddress` validation). Public DNS behavior may vary by network/location/provider policy; choose stable positive/root domains for your environment.

## Caveats

- Keep thread counts reasonable to avoid appearing abusive to networks/resolvers.
- Only IPv4 DNS resolvers are validated; IPv6 addresses are skipped.
- Root/positive domains should be stable and not heavily geo-personalized for your use case. Geo-variance can cause false rejections depending on baseline vantage points.
- Baseline "independence" is a provider-group heuristic, not a cryptographic or organizational guarantee.

## Deployment verification checklist

Run these on a disposable host. Commands assume a pipx install (`~/.local/bin/dnsvalidator`).

```bash
# 0. Isolated environment
python3 --version
dnsvalidator --version
dnsvalidator --help >/dev/null; echo "help exit=$?"

# 1. Argument handling: usage errors must exit 3 (not 2)
dnsvalidator --not-a-real-flag >/dev/null 2>&1; echo "usage exit=$?"     # 3

# 2. Quad9 REFUSED repro: one baseline refuses, others healthy -> still works
#    (expected: run proceeds; REFUSED baseline is excluded and logged as ERROR)
dnsvalidator -t 1.1.1.1 -r iana.org -threads 1 -timeout 30 \
  --baseline 9.9.9.9 --baseline 1.1.1.1 --baseline 8.8.8.8 --no-color; echo "exit=$?"

# 3. Insufficient independent baselines -> must fail closed with exit 2
dnsvalidator -t 1.1.1.1 -r iana.org --no-color \
  --baseline 1.1.1.1 --baseline 1.0.0.1 --min-baselines 2; echo "exit=$?"   # 2

# 4. Zero accepted resolvers -> exit 1, output file preserved
echo "previous-content" > /tmp/out.txt
dnsvalidator -t 203.0.113.250 -r iana.org --no-color -threads 1 -o /tmp/out.txt
echo "exit=$?"; cat /tmp/out.txt        # exit=1, previous-content preserved

# 5. Success path -> exit 0, only validated addresses written
dnsvalidator -tL resolvers.txt -threads 20 -o /tmp/validated.txt; echo "exit=$?"
grep -Ev '^([0-9]{1,3}\.){3}[0-9]{1,3}$' /tmp/validated.txt && echo "UNEXPECTED CONTENT"

# 6. Interrupt handling -> exit 130, output preserved, no temp files left
mkdir -p /tmp/dvtest && cd /tmp/dvtest && printf 'previous\n' > out.txt
(dnsvalidator -tL resolvers.txt -threads 5 -o /tmp/dvtest/out.txt & echo $! > pid) ; sleep 3
kill -TERM "$(cat pid)"; wait "$(cat pid)"; echo "interrupt exit=$?"   # 130
cat /tmp/dvtest/out.txt; ls -a /tmp/dvtest   # no .dnsvalidator-*.tmp

# 7. Overall timeout -> exit 124, output preserved
dnsvalidator -tL large-list.txt -threads 5 -timeout 5 -o /tmp/dvtest/out.txt; echo "exit=$?"  # 124
```

Live tests that require network access (run separately, once with the VPN
connected and once disconnected, from the real target network):

```bash
# A. Baseline reachability from this network
for r in 1.1.1.1 8.8.8.8 9.9.9.9; do dig +short +time=3 @$r iana.org A; done
# B. With VPN connected
dnsvalidator -tL resolvers.txt -threads 20 -timeout 300 -o resolvers-vpn.txt --no-color
# C. With VPN disconnected
dnsvalidator -tL resolvers.txt -threads 20 -timeout 300 -o resolvers-direct.txt --no-color
# D. Compare: a large difference indicates provider-level filtering/interception
comm -3 <(sort -u resolvers-vpn.txt) <(sort -u resolvers-direct.txt) | wc -l
```

Note: steps 1–7 and tests A–D above are the validation procedure; only the
Windows-local unit tests and wheel/sdist install were executed in this review.

## License and attribution

DNSValidator is free software licensed under the **GNU General Public License
v3.0**. See [LICENSE](LICENSE) for the full license text.

- **Original work**: Copyright (C) James McLean
  ([@vortexau](https://twitter.com/vortexau)) and Michael Skelton
  ([@codingo_](https://twitter.com/codingo_)).
- **Original upstream project**: <https://github.com/vortexau/dnsvalidator>
- **This repository**: <https://github.com/MEl-Deeb/dnsvalidator>

This repository is a modified version of the upstream project. Modifications
made in 2026 (2026-12-01) include: configurable trusted baseline resolvers with
provider-group independence accounting, resilience to individual baseline
failures, bounded task submission with an overall timeout, atomic output
replacement, expanded test coverage, packaging and licensing fixes, and Python
3.12 compatibility.

The original author metadata, the runtime banner credits, `CREDITS.md` and the
upstream links in this README are preserved as they appeared upstream.
