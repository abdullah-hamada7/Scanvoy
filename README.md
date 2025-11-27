# Scanvoy => Scan + Envoy (a messenger/scout that goes out to scan networks)

Network scanner written in Go. Implements Nmap's core functionality.

## Features

- **TCP Scan Types**
  - SYN scan (-sS)
  - Connect scan (-sT)
  - ACK scan (-sA)
  - FIN/NULL/Xmas scans (-sF/-sN/-sX)
  - Window scan (-sW)
  - UDP scan (-sU)

- **Target Specification**
  - Single IPs
  - CIDR (192.168.1.0/24)
  - IP ranges (192.168.1.1-50)
  - File input
  - Exclusion lists

- **Timing Control**
  - Templates T0-T5
  - Rate limiting
  - Parallel execution
  - Adaptive timeouts

- **Output**
  - Text format (-oN)
  - JSON format (-oJ)
  - XML format (-oX)
  - Console output

- **Interfaces**
  - CLI with comprehensive flags
  - Interactive menu (TCP Connect default, root warnings)

## Installation

### Build from Source

```bash
git clone https://github.com/scanvoy/scanvoy
cd scanvoy
make build
```

### Install System-Wide

```bash
sudo make install
```

This installs the binary to `/usr/local/bin/scanvoy`.

## Usage

### Command-Line Mode

```bash
scanvoy -h 192.168.1.1 -p 80,443
```

### Interactive Mode

Simply run without arguments to enter interactive mode:

```bash
scanvoy
```

## Command-Line Options

### Target Specification

```
-h <hosts>           Target hosts (comma-separated)
-iL <file>           Input targets from file
-exclude <hosts>     Exclude hosts
-exclude-file <file> Exclude hosts from file
-resolve             Resolve DNS (default: true)
-no-dns              Skip DNS resolution
```

### Scan Techniques

```
-s <type>            Scan type (default: sS)
                     sS: SYN scan (requires root)
                     sT: TCP Connect scan
                     sA: ACK scan
                     sF: FIN scan
                     sN: NULL scan
                     sX: Xmas scan
                     sU: UDP scan
```

### Port Specification

```
-p <ports>           Ports to scan (default: 1-1000)
                     Examples: 80, 1-100, 80,443,8080
```

### Timing and Performance

```
-T <0-5>             Timing template (default: 3)
                     0: Paranoid, 1: Sneaky, 2: Polite
                     3: Normal, 4: Aggressive, 5: Insane
-max-parallel <n>    Max parallel scans
-timeout <seconds>   Timeout per probe (default: 2)
```

### Output

```
-oN <file>           Normal output
-oJ <file>           JSON output
-append-output       Append to output files
```

### Misc

```
-v                   Verbose output
-d                   Debug output
-version             Show version
-help                Show help
```

## Examples

### Basic Port Scan

```bash
scanvoy -h 192.168.1.1 -p 80,443
```

### Scan Subnet with SYN Scan

```bash
sudo scanvoy -h 192.168.1.0/24 -s sS -T4
```

### Scan from File with JSON Output

```bash
scanvoy -iL targets.txt -s sT -oJ results.json
```

### Fast Scan of Common Ports

```bash
sudo scanvoy -h example.com -p 1-1000 -T5
```

### Stealth Scan

```bash
sudo scanvoy -h 192.168.1.1 -s sF -p 1-65535 -T1
```

### UDP Scan

```bash
sudo scanvoy -h 192.168.1.1 -s sU -p 53,161,123
```

### Window Scan

```bash
sudo scanvoy -h 192.168.1.1 -s sW -p 80,443
```

### XML Output

```bash
scanvoy -h 192.168.1.1 -p 80,443 -s sT -oX results.xml
```

## Privileges

Some scan types require root privileges or the `CAP_NET_RAW` capability:

- SYN scan (-sS)
- FIN/NULL/Xmas scans (-sF/-sN/-sX)
- ACK scan (-sA)

TCP Connect scan (-sT) works without special privileges.

## Output Formats

### Normal Text

Human-readable format similar to Nmap's default output.

### JSON

Machine-readable JSON format with structured data:

```json
{
  "start_time": "2024-11-24T16:00:00+02:00",
  "end_time": "2024-11-24T16:01:30+02:00",
  "duration_seconds": 90.5,
  "results": [
    {
      "ip": "192.168.1.1",
      "status": "up",
      "ports": [
        {
          "port": 80,
          "state": "open",
          "reason": "syn-ack"
        }
      ]
    }
  ],
  "summary": {
    "total_hosts": 1,
    "open_ports": 1
  }
}
```

## Development

### Build

```bash
make build
```

### Run Tests

```bash
make test
```

### Format Code

```bash
make fmt
```

### Clean

```bash
make clean
```

## Architecture

Scanvoy is organized into modular packages:

- `pkg/target` - Target parsing and management
- `pkg/scan` - Scan engine and implementations
- `pkg/raw` - Raw socket operations
- `pkg/timing` - Rate limiting and timing profiles
- `pkg/output` - Output formatting
- `pkg/ui` - CLI and menu interfaces
- `pkg/utils` - Utilities and helpers

## License

MIT

## Disclaimer

For authorized security testing only. Obtain permission before scanning.

## Contributing

See contributing guidelines:

- [CONTRIBUTING.md](CONTRIBUTING.md) - Code style, testing
- [TECHNICAL_REFERENCE.md](TECHNICAL_REFERENCE.md) - Architecture details
- [docs/USAGE.md](docs/USAGE.md) - Usage examples

### Contributor Setup

1. Fork repository
2. Create branch
3. Read TECHNICAL_REFERENCE.md
4. Make changes
5. Add tests
6. Submit PR

## Author

Abdullah Hamada
