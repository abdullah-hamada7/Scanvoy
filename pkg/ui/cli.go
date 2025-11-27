package ui

import (
	"flag"
	"fmt"
	"strings"

	"github.com/scanvoy/scanvoy/pkg/scan"
	"github.com/scanvoy/scanvoy/pkg/timing"
	"github.com/scanvoy/scanvoy/pkg/utils"
)

type CLIConfig struct {
	Targets     []string
	TargetFile  string
	Exclude     []string
	ExcludeFile string
	ResolveDNS  bool
	NoDNS       bool

	ScanType string
	Ports    string

	TimingLevel int
	MaxParallel int
	Timeout     int

	OutputNormal string
	OutputJSON   string
	OutputXML    string
	OutputGrep   string
	AppendOutput bool

	Verbose bool
	Debug   bool
	Version bool
	Help    bool
}

var VERSION = "1.0.0"

func ParseCLI(args []string) (*CLIConfig, error) {
	config := &CLIConfig{}

	fs := flag.NewFlagSet("scanvoy", flag.ContinueOnError)

	var targets string
	fs.StringVar(&targets, "h", "", "Target hosts (comma-separated)")
	fs.StringVar(&config.TargetFile, "iL", "", "Input from file")
	var exclude string
	fs.StringVar(&exclude, "exclude", "", "Exclude hosts (comma-separated)")
	fs.StringVar(&config.ExcludeFile, "exclude-file", "", "Exclude from file")
	fs.BoolVar(&config.ResolveDNS, "resolve", true, "Resolve DNS")
	fs.BoolVar(&config.NoDNS, "no-dns", false, "Skip DNS resolution")

	fs.StringVar(&config.ScanType, "s", "sS", "Scan type (sS, sT, sA, sF, sN, sX, sU)")
	fs.StringVar(&config.Ports, "p", "1-1000", "Ports to scan")

	fs.IntVar(&config.TimingLevel, "T", 3, "Timing template (0-5)")
	fs.IntVar(&config.MaxParallel, "max-parallel", 0, "Max parallel scans")
	fs.IntVar(&config.Timeout, "timeout", 2, "Timeout in seconds")

	fs.StringVar(&config.OutputNormal, "oN", "", "Normal output file")
	fs.StringVar(&config.OutputJSON, "oJ", "", "JSON output file")
	fs.StringVar(&config.OutputXML, "oX", "", "XML output file")
	fs.StringVar(&config.OutputGrep, "oG", "", "Grepable output file")
	fs.BoolVar(&config.AppendOutput, "append-output", false, "Append to output files")

	fs.BoolVar(&config.Verbose, "v", false, "Verbose output")
	fs.BoolVar(&config.Debug, "d", false, "Debug output")
	fs.BoolVar(&config.Version, "version", false, "Show version")
	fs.BoolVar(&config.Help, "help", false, "Show help")

	fs.Usage = func() {
		printUsage()
	}

	if err := fs.Parse(args); err != nil {
		if err == flag.ErrHelp {
			config.Help = true
			return config, nil
		}
		return nil, err
	}

	if targets != "" {
		config.Targets = strings.Split(targets, ",")
	}

	if exclude != "" {
		config.Exclude = strings.Split(exclude, ",")
	}

	if config.NoDNS {
		config.ResolveDNS = false
	}

	return config, nil
}

func printUsage() {
	fmt.Println("Scanvoy - Advanced Network Scanner")
	fmt.Printf("Version: %s\n\n", VERSION)
	fmt.Println("Usage: scanvoy [options]")
	fmt.Println("\nTarget Specification:")
	fmt.Println("  -h <hosts>           Target hosts (comma-separated)")
	fmt.Println("                       Examples: 192.168.1.1, 192.168.1.0/24, 192.168.1.1-50")
	fmt.Println("  -iL <file>           Input targets from file")
	fmt.Println("  -exclude <hosts>     Exclude hosts")
	fmt.Println("  -exclude-file <file> Exclude hosts from file")
	fmt.Println("  -resolve             Resolve DNS (default: true)")
	fmt.Println("  -no-dns              Skip DNS resolution")
	fmt.Println("\nScan Techniques:")
	fmt.Println("  -s <type>            Scan type (default: sS)")
	fmt.Println("                       sS: SYN scan (requires root)")
	fmt.Println("                       sT: TCP Connect scan")
	fmt.Println("                       sA: ACK scan (firewall detection)")
	fmt.Println("                       sF: FIN scan")
	fmt.Println("                       sN: NULL scan")
	fmt.Println("                       sX: Xmas scan")
	fmt.Println("                       sU: UDP scan")
	fmt.Println("\nPort Specification:")
	fmt.Println("  -p <ports>           Ports to scan (default: 1-1000)")
	fmt.Println("                       Examples: 80, 1-100, 80,443,8080")
	fmt.Println("\nTiming and Performance:")
	fmt.Println("  -T <0-5>             Timing template (default: 3)")
	fmt.Println("                       0: Paranoid, 1: Sneaky, 2: Polite")
	fmt.Println("                       3: Normal, 4: Aggressive, 5: Insane")
	fmt.Println("  -max-parallel <n>    Max parallel scans")
	fmt.Println("  -timeout <seconds>   Timeout per probe (default: 2)")
	fmt.Println("\nOutput:")
	fmt.Println("  -oN <file>           Normal output")
	fmt.Println("  -oJ <file>           JSON output")
	fmt.Println("  -oX <file>           XML output")
	fmt.Println("  -oG <file>           Grepable output")
	fmt.Println("  -append-output       Append to output files")
	fmt.Println("\nMisc:")
	fmt.Println("  -v                   Verbose output")
	fmt.Println("  -d                   Debug output")
	fmt.Println("  -version             Show version")
	fmt.Println("  -help                Show this help")
	fmt.Println("\nExamples:")
	fmt.Println("  scanvoy -h 192.168.1.1 -p 80,443")
	fmt.Println("  scanvoy -h 192.168.1.0/24 -s sS -T4")
	fmt.Println("  scanvoy -iL targets.txt -s sT -oJ results.json")
}

func (c *CLIConfig) Validate() error {
	if c.Version || c.Help {
		return nil
	}

	if len(c.Targets) == 0 && c.TargetFile == "" {
		return utils.NewInvalidArgumentError("no targets specified (use -h or -iL)")
	}

	if c.TimingLevel < 0 || c.TimingLevel > 5 {
		return utils.NewInvalidArgumentError("timing level must be 0-5")
	}

	scanType := strings.TrimPrefix(c.ScanType, "-")
	if _, err := scan.ParseScanType(scanType); err != nil {
		return utils.NewInvalidArgumentError(fmt.Sprintf("invalid scan type: %s", c.ScanType))
	}

	if c.Ports == "" {
		return utils.NewInvalidArgumentError("no ports specified")
	}

	return nil
}

func (c *CLIConfig) GetScanTypes() ([]scan.ScanType, error) {
	scanType := strings.TrimPrefix(c.ScanType, "-")
	st, err := scan.ParseScanType(scanType)
	if err != nil {
		return nil, err
	}
	return []scan.ScanType{st}, nil
}

func (c *CLIConfig) GetTimingProfile() timing.Profile {
	profile := timing.GetProfile(c.TimingLevel)
	if c.MaxParallel > 0 {
		profile.MaxParallel = c.MaxParallel
	}
	return profile
}
