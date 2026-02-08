# ReconCLI

ReconCLI is lightweight pythoncoded recon tool designed for basic network and web scanning

It performs:

- DNS Resolution
- TCP Port Scanning
- HTTP header scraping
- robots.txt discovery

---

## Features

- Resolves domains to IPV4 addresses
- Scans for open tcp ports
- Fetch HTTP/HTTPS headers
- Retrieves robots.txt file
- HTTPS to HTTP fallback on fail
- Configurable timeout and port ranges
- User-friendly CLI interface

---

## Requirements

- Python 3.8+
- No external libs

## Usage
Basic syntax:
- py recon.py --domain <domain> [mode] [options]

Port Scanning:
- py recon.py --domain example.com -scan
Custom Range:
- py recon.py --domain example.com -scan --startport 20 --endport 200
With timeout:
- py recon.py --domain example.com -scan --startport 20 --endport 200 --timeout 0.5
HTTP Headers:
- py recon.py --domain example.com --headers
Robots Discovery:
-py recon.py --domain example.com --robots

## Example
- py recon.py --domain google.com --scan --startport 80 --endport 100

[+] Resolving google.com..

[+] Resolved google.com

[+] A Records:

-> 172.217.21.14

[+] Staring Scan..

Timeout 0.5s

Scanning Ports 80-100..

Scanning IP 1/1: 172.217.21.14

[OPEN] 80

## Disclaimer
This tool is intended for:
- Authorized security testing
- Educational purposes

## Author
Developed By: Youssef Shamas


