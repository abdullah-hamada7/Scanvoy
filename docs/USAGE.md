# Scanvoy - Additional Usage Examples

## Quick Reference

### Target Specification Examples

```bash
# Single IP
scanvoy -h 192.168.1.1

# Multiple IPs
scanvoy -h 192.168.1.1,192.168.1.2,192.168.1.3

# CIDR notation
scanvoy -h 192.168.1.0/24

# IP range
scanvoy -h 192.168.1.1-50

# Hostname
scanvoy -h example.com

# From file
scanvoy -iL targets.txt

# With exclusions
scanvoy -h 192.168.1.0/24 -exclude 192.168.1.1,192.168.1.100
```

### Port Specification Examples

```bash
# Single port
scanvoy -h target -p 80

# Multiple ports
scanvoy -h target -p 22,80,443

# Port range
scanvoy -h target -p 1-1000

# Mixed
scanvoy -h target -p 22,80-100,443,8000-9000
```

### Scan Type Examples

```bash
# TCP Connect scan (no root required)
scanvoy -h target -s sT -p 80,443

# SYN scan (requires root)
sudo scanvoy -h target -s sS -p 1-1000

# ACK scan for firewall detection (requires root)
sudo scanvoy -h target -s sA -p 80,443

# FIN scan (requires root)
sudo scanvoy -h target -s sF -p 1-65535

# NULL scan (requires root)
sudo scanvoy -h target -s sN -p 1-1000

# Xmas scan (requires root)
sudo scanvoy -h target -s sX -p 1-1000

# UDP scan (requires root)
sudo scanvoy -h target -s sU -p 53,161,123
```

### Timing Profile Examples

```bash
# Paranoid - extremely slow, IDS evasion
scanvoy -h target -T 0

# Sneaky - slow
scanvoy -h target -T 1

# Polite - reduced load
scanvoy -h target -T 2

# Normal (default)
scanvoy -h target -T 3

# Aggressive - fast
scanvoy -h target -T 4

# Insane - very fast
scanvoy -h target -T 5
```

### Output Examples

```bash
# Normal text output to file
scanvoy -h target -oN scan_results.txt

# JSON output to file
scanvoy -h target -oJ scan_results.json

# Both outputs
scanvoy -h target -oN results.txt -oJ results.json

# Append to existing file
scanvoy -h target -oJ results.json -append-output
```

### Real-World Scenarios

#### Scenario 1: Quick Web Server Check
```bash
scanvoy -h example.com -p 80,443,8080,8443 -s sT
```

#### Scenario 2: Stealthy Network Reconnaissance
```bash
sudo scanvoy -h 192.168.1.0/24 -s sS -p 1-1000 -T 1 -oJ recon.json
```

#### Scenario 3: Fast Service Discovery
```bash
sudo scanvoy -iL targets.txt -s sS -p 21,22,23,25,80,443,3389 -T 4
```

#### Scenario 4: UDP Service Check
```bash
sudo scanvoy -h target -s sU -p 53,67,68,123,161,162,514 -T 3
```

#### Scenario 5: Comprehensive Scan with Logging
```bash
sudo scanvoy -h 192.168.1.0/24 -s sS -p 1-65535 -T 2 -oJ full_scan.json -v
```

## Interactive Mode Guide

Launch interactive mode by running without arguments:

```bash
scanvoy
```

Then follow these steps:

1. **Configure Targets** (Option 1)
   - Enter target IPs, CIDR blocks, or ranges
   - Example: `192.168.1.1, 192.168.1.0/24`

2. **Select Scan Type** (Option 2)
   - Choose from the menu (1-7)
   - Remember: SYN, FIN, NULL, Xmas, and UDP scans require root

3. **Configure Ports** (Option 3)
   - Specify ports or ranges
   - Example: `80,443,8000-9000`

4. **Set Timing Profile** (Option 4)
   - Choose T0-T5 based on your needs

5. **Configure Output** (Option 5)
   - Choose console, JSON file, or text file

6. **View Configuration** (Option 6)
   - Review your settings before scanning

7. **Start Scan** (Option 7)
   - Begin the scan with configured settings

## Building and Installation

### Build from Source
```bash
cd Scanvoy
make build
```

### Install System-Wide
```bash
sudo make install
```

### Clean Build Artifacts
```bash
make clean
```

### Format Code
```bash
make fmt
```

## Troubleshooting

### Permission Denied Error
If you see "insufficient privileges", run with sudo:
```bash
sudo scanvoy -h target -s sS
```

### No Targets Specified
Ensure you provide targets with `-h` flag:
```bash
scanvoy -h 192.168.1.1
```

### Invalid Port Specification
Check port format is correct:
```bash
# Correct
scanvoy -h target -p 80,443
scanvoy -h target -p 1-1000

# Incorrect
scanvoy -h target -p 80-  # Missing end of range
```

## Advanced Tips

1. **Combine with grep for filtering:**
   ```bash
   scanvoy -h subnet -oN results.txt
   grep "open" results.txt
   ```

2. **Scan multiple subnets:**
   ```bash
   echo "192.168.1.0/24" > targets.txt
   echo "192.168.2.0/24" >> targets.txt
   scanvoy -iL targets.txt
   ```

3. **Use JSON with jq for parsing:**
   ```bash
   scanvoy -h target -oJ results.json
   jq '.results[].ports[] | select(.state=="open")' results.json
   ```

4. **Verbose mode for debugging:**
   ```bash
   scanvoy -h target -v
   ```

5. **Debug mode for development:**
   ```bash
   scanvoy -h target -d
   ```
