# ScanAd

ScanAd is a Python tool that automates network reconnaissance by combining **traceroute** and **nmap** scans. It traces the route to a target, identifies hops, and then scans each hop (host or network) for open ports, producing clean, actionable results.

## Features

- Run traceroute to a target and extract all hops.
- Perform nmap scans on each hop (supports host or network mode).
- Only reports hosts with open ports.
- Generates multiple outputs:
  - `final_results.txt` – clean IP:ports mapping, one line per host.
  - `summary.txt` – human-readable summary of results.
  - `nmap_<target>.txt` – raw nmap outputs for targets with open ports.
  - Optional JSON output for easy integration.
- Supports concurrent scanning with configurable thread count.
- Automatically checks for and can install required tools (`nmap` and `traceroute`).

## Requirements

- Python 3.x
- Linux system (requires `nmap` and `traceroute`)
- Optional: `sudo` privileges for SYN scans (`-sS`)

### Install dependencies

```bash
sudo apt update
sudo apt install nmap traceroute -y
````

Or use the script with `--auto-install` to attempt automatic installation.

## Installation

1. Clone the repository:

```bash
git clone https://github.com/arnobmonir/scanad.git
cd scanad
```

2. Ensure dependencies are installed (`nmap` and `traceroute`).

## Usage

Basic usage:

```bash
sudo python3 scanad.py --target 8.8.8.8 --ports 22,80,443
```

Scan a network with a specific prefix:

```bash
python3 scanad.py -t google.com -p 80 --mode network --prefix 24
```

### Options

* `--target, -t` : Target host or domain (default: `8.8.8.8`)
* `--ports, -p` : Comma-separated ports or port ranges to scan (required)
* `--mode` : Scan mode (`host` or `network`, default: `host`)
* `--prefix` : Network prefix when using network mode (default: `24`)
* `--outdir` : Output directory (default: `./scan_results/<timestamp>/`)
* `--no-sudo-scan` : Force TCP connect scan (`-sT`) instead of SYN scan
* `--nmap-extra` : Additional nmap arguments
* `--concurrency` : Number of concurrent scans (default: `4`)
* `--json` : Save results in JSON format
* `--auto-install` : Automatically install missing tools

### Output

* `final_results.txt` : Clean IP-to-ports mapping (only hosts with open ports)
* `summary.txt` : Human-readable scan summary
* `traceroute_raw.txt` : Raw traceroute output
* `nmap_<target>.txt` : Detailed nmap results for each target with open ports
* Optional JSON file (`scan_results.json`) if `--json` is used

## Example

```bash
sudo python3 scanad.py -t 8.8.8.8 -p 22,80 --concurrency 6 --json
```

Outputs:

```
scan_results/
├── final_results.txt
├── hops.txt
├── summary.txt
├── traceroute_raw.txt
├── nmap_8.8.8.8.txt
└── scan_results.json
```

## Contributing

Contributions, issues, and feature requests are welcome. To contribute:

1. Fork the repository
2. Create a feature branch (`git checkout -b my-feature`)
3. Commit your changes (`git commit -m "Add feature"`)
4. Push to the branch (`git push origin my-feature`)
5. Open a pull request

## License

MIT License. See [LICENSE](LICENSE) for details.

## Disclaimer

Intended for educational or authorized security testing only. The author is not responsible for misuse.

