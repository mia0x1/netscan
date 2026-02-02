# netscan

A small Python-based port scanner for IPv4 targets in your homelab or home network

- ICMP host discovery
- TCP connect scan
- Banner grabbing (best effort)
- Optional JSON export

> **Disclaimer:** Only use this on networks you own or where you have explicit permission to test.

## Requirements

- Python 3.X
- Linux or macOS
- For dependencies see `requirements.txt`

## Installation

### Create a virtual environment

```bash
python3 -m venv .venv
source .venv/bin/activate
```

### Install dependencies

```bash
pip3 install -r requirements.txt
```

## Usage

Display help:

```bash
python netscan.py -h
```

Scan a single host:

```bash
python3 netscan.py -H 10.10.0.1
```

Scan a range of hosts:

```bash
python3 netscan.py -r 10.10.0.1-10.10.0.10
```

Scan a subnet:

```bash
python3 netscan.py -s 10.10.0.0/24
```

Specify port range:

```bash
python3 netscan.py -H 10.10.0.1 -p 1-80
```

Export to JSON:

```bash
python3 netscan.py -H 10.10.0.1 -p 1-80 --json
```


## Notes and Limitations

- Hosts might be missed due to failing ICMP discovery
- Banner grabbing is still passive and best effort
- Large subnets will take long time to scan
- Windows is currently not supported

## License

MIT
