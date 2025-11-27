package ui

import (
	"bufio"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/scanvoy/scanvoy/pkg/scan"
	"github.com/scanvoy/scanvoy/pkg/timing"
)

type MenuConfig struct {
	Targets      []string
	ScanTypes    []scan.ScanType
	Ports        string
	TimingLevel  int
	OutputFile   string
	OutputFormat string
}

func ShowInteractiveMenu() (*MenuConfig, error) {
	reader := bufio.NewReader(os.Stdin)
	config := &MenuConfig{
		TimingLevel: 3,
		Ports:       "1-1000",
	}

	fmt.Println("\n╔══════════════════════════════════════════════════╗")
	fmt.Println("║   Scanvoy - Advanced Network Scanner v1.0.0    ║")
	fmt.Println("╚══════════════════════════════════════════════════╝")
	fmt.Println()

	for {
		fmt.Println("\n┌────────────────────────────────────────────────┐")
		fmt.Println("│              Main Menu                         │")
		fmt.Println("└────────────────────────────────────────────────┘")
		fmt.Println()
		fmt.Println("  1) Configure Targets")
		fmt.Println("  2) Select Scan Type")
		fmt.Println("  3) Configure Ports")
		fmt.Println("  4) Set Timing Profile")
		fmt.Println("  5) Configure Output")
		fmt.Println("  6) View Configuration")
		fmt.Println("  7) Start Scan")
		fmt.Println("  8) Exit")
		fmt.Println()
		fmt.Print("Select option: ")

		choice, _ := reader.ReadString('\n')
		choice = strings.TrimSpace(choice)

		switch choice {
		case "1":
			if err := configureTargets(reader, config); err != nil {
				fmt.Printf("Error: %v\n", err)
			}
		case "2":
			if err := configureScanType(reader, config); err != nil {
				fmt.Printf("Error: %v\n", err)
			}
		case "3":
			if err := configurePorts(reader, config); err != nil {
				fmt.Printf("Error: %v\n", err)
			}
		case "4":
			if err := configureTiming(reader, config); err != nil {
				fmt.Printf("Error: %v\n", err)
			}
		case "5":
			if err := configureOutput(reader, config); err != nil {
				fmt.Printf("Error: %v\n", err)
			}
		case "6":
			viewConfiguration(config)
		case "7":
			if len(config.Targets) == 0 {
				fmt.Println("\nError: No targets configured. Please configure targets first.")
				continue
			}
			if len(config.ScanTypes) == 0 {
				fmt.Println("\nError: No scan type selected. Please select a scan type.")
				continue
			}
			return config, nil
		case "8":
			fmt.Println("\nExiting Scanvoy.")
			os.Exit(0)
		default:
			fmt.Println("\nInvalid option. Please try again.")
		}
	}
}

func configureTargets(reader *bufio.Reader, config *MenuConfig) error {
	fmt.Println("\n┌────────────────────────────────────────────────┐")
	fmt.Println("│          Target Configuration                  │")
	fmt.Println("└────────────────────────────────────────────────┘")
	fmt.Println("\nEnter targets (comma-separated):")
	fmt.Println("Examples: 192.168.1.1, 192.168.1.0/24, 192.168.1.1-50")
	fmt.Print("\nTargets: ")

	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)

	if input == "" {
		return fmt.Errorf("no targets specified")
	}

	config.Targets = strings.Split(input, ",")
	for i := range config.Targets {
		config.Targets[i] = strings.TrimSpace(config.Targets[i])
	}

	fmt.Printf("\n✓ Configured %d target(s)\n", len(config.Targets))
	return nil
}

func configureScanType(reader *bufio.Reader, config *MenuConfig) error {
	fmt.Println("\n┌────────────────────────────────────────────────┐")
	fmt.Println("│          Scan Type Selection                   │")
	fmt.Println("└────────────────────────────────────────────────┘")
	fmt.Println()
	fmt.Println("  1) TCP Connect Scan (-sT) [recommended, no root needed]")
	fmt.Println("  2) SYN Scan (-sS) [requires root]")
	fmt.Println("  3) ACK Scan (-sA) [requires root, firewall detection]")
	fmt.Println("  4) FIN Scan (-sF) [requires root]")
	fmt.Println("  5) NULL Scan (-sN) [requires root]")
	fmt.Println("  6) Xmas Scan (-sX) [requires root]")
	fmt.Println("  7) UDP Scan (-sU) [requires root]")
	fmt.Print("\nSelect scan type: ")

	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)

	var scanType scan.ScanType
	switch input {
	case "1":
		scanType = scan.ScanTypeConnect
	case "2":
		scanType = scan.ScanTypeSYN
	case "3":
		scanType = scan.ScanTypeACK
	case "4":
		scanType = scan.ScanTypeFIN
	case "5":
		scanType = scan.ScanTypeNULL
	case "6":
		scanType = scan.ScanTypeXMAS
	case "7":
		scanType = scan.ScanTypeUDP
	default:
		return fmt.Errorf("invalid scan type selection")
	}

	config.ScanTypes = []scan.ScanType{scanType}
	fmt.Printf("\n✓ Selected scan type: %s\n", scanType)
	
	if scanType != scan.ScanTypeConnect {
		fmt.Println("\n⚠ WARNING: This scan type requires root privileges")
		fmt.Println("  Run with: sudo ./scanvoy")
	}
	
	return nil
}

func configurePorts(reader *bufio.Reader, config *MenuConfig) error {
	fmt.Println("\n┌────────────────────────────────────────────────┐")
	fmt.Println("│          Port Configuration                    │")
	fmt.Println("└────────────────────────────────────────────────┘")
	fmt.Println("\nEnter port specification:")
	fmt.Println("Examples: 80, 1-1000, 80,443,8080")
	fmt.Printf("\nPorts (current: %s): ", config.Ports)

	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)

	if input != "" {
		config.Ports = input
	}

	fmt.Printf("\n✓ Port configuration: %s\n", config.Ports)
	return nil
}

func configureTiming(reader *bufio.Reader, config *MenuConfig) error {
	fmt.Println("\n┌────────────────────────────────────────────────┐")
	fmt.Println("│          Timing Profile                        │")
	fmt.Println("└────────────────────────────────────────────────┘")
	fmt.Println()
	fmt.Println("  0) T0 - Paranoid (extremely slow, IDS evasion)")
	fmt.Println("  1) T1 - Sneaky (slow)")
	fmt.Println("  2) T2 - Polite (reduced load)")
	fmt.Println("  3) T3 - Normal (default)")
	fmt.Println("  4) T4 - Aggressive (fast)")
	fmt.Println("  5) T5 - Insane (very fast, may miss results)")
	fmt.Printf("\nSelect timing (current: T%d): ", config.TimingLevel)

	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)

	if input != "" {
		level, err := strconv.Atoi(input)
		if err != nil || level < 0 || level > 5 {
			return fmt.Errorf("invalid timing level (must be 0-5)")
		}
		config.TimingLevel = level
	}

	profile := timing.GetProfile(config.TimingLevel)
	fmt.Printf("\n✓ Timing profile: %s\n", profile.Name)
	return nil
}

func configureOutput(reader *bufio.Reader, config *MenuConfig) error {
	fmt.Println("\n┌────────────────────────────────────────────────┐")
	fmt.Println("│          Output Configuration                  │")
	fmt.Println("└────────────────────────────────────────────────┘")
	fmt.Println()
	fmt.Println("  1) Console only (default)")
	fmt.Println("  2) JSON file")
	fmt.Println("  3) Normal text file")
	fmt.Print("\nSelect output: ")

	input, _ := reader.ReadString('\n')
	input = strings.TrimSpace(input)

	switch input {
	case "1", "":
		config.OutputFile = ""
		config.OutputFormat = ""
		fmt.Println("\n✓ Output to console only")
	case "2":
		fmt.Print("\nEnter JSON filename: ")
		filename, _ := reader.ReadString('\n')
		filename = strings.TrimSpace(filename)
		config.OutputFile = filename
		config.OutputFormat = "json"
		fmt.Printf("\n✓ JSON output: %s\n", filename)
	case "3":
		fmt.Print("\nEnter text filename: ")
		filename, _ := reader.ReadString('\n')
		filename = strings.TrimSpace(filename)
		config.OutputFile = filename
		config.OutputFormat = "normal"
		fmt.Printf("\n✓ Normal output: %s\n", filename)
	default:
		return fmt.Errorf("invalid output selection")
	}

	return nil
}

func viewConfiguration(config *MenuConfig) {
	fmt.Println("\n┌────────────────────────────────────────────────┐")
	fmt.Println("│          Current Configuration                 │")
	fmt.Println("└────────────────────────────────────────────────┘")
	fmt.Println()

	fmt.Printf("Targets: %v\n", config.Targets)

	if len(config.ScanTypes) > 0 {
		fmt.Printf("Scan Type: %s\n", config.ScanTypes[0])
	} else {
		fmt.Println("Scan Type: Not configured")
	}

	fmt.Printf("Ports: %s\n", config.Ports)

	profile := timing.GetProfile(config.TimingLevel)
	fmt.Printf("Timing: %s\n", profile.Name)

	if config.OutputFile != "" {
		fmt.Printf("Output: %s (%s format)\n", config.OutputFile, config.OutputFormat)
	} else {
		fmt.Println("Output: Console")
	}
}
