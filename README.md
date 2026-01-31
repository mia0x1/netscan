# network mapper

A Python port scanner to scan IPv4 targets in your homelab / home network

> **Note:** Only use this on the networks you own or where you have explicit permission to test.

## Requirements

- Python 3.X
- Linux or macOS
- For dependencies see `requirements.txt`

## Setup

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

Display help

```bash
python mapper.py -h
```

### Basic examples

Scan a single host:

```bash
python3 mapper.py -H 10.10.0.1
```

Scan a range of hosts:

```bash
python3 mapper.py -r 10.10.0.1-10.10.0.10
```

Scan a subnet:

```bash
python3 mapper.py -s 10.10.0.0/24
```