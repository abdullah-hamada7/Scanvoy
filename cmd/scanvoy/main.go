package main

import (
	"fmt"
	"os"
	"time"

	"github.com/scanvoy/scanvoy/pkg/output"
	"github.com/scanvoy/scanvoy/pkg/scan"
	"github.com/scanvoy/scanvoy/pkg/target"
	"github.com/scanvoy/scanvoy/pkg/timing"
	"github.com/scanvoy/scanvoy/pkg/ui"
	"github.com/scanvoy/scanvoy/pkg/utils"
)

func main() {
	utils.InitLogger(utils.INFO, true, false)
	logger := utils.GetLogger()

	args := os.Args[1:]

	if len(args) == 0 {
		runInteractiveMode()
		return
	}

	config, err := ui.ParseCLI(args)
	if err != nil {
		logger.Error("Failed to parse arguments: %v", err)
		os.Exit(1)
	}

	if config.Version {
		fmt.Printf("Scanvoy version %s\n", ui.VERSION)
		os.Exit(0)
	}

	if config.Help {
		os.Exit(0)
	}

	if err := config.Validate(); err != nil {
		logger.Error("Configuration error: %v", err)
		os.Exit(1)
	}

	if config.Debug {
		utils.SetLevel(utils.DEBUG)
	} else if config.Verbose {
		utils.SetLevel(utils.INFO)
	}

	utils.CheckPrivileges()

	runCLIMode(config)
}

func runCLIMode(config *ui.CLIConfig) {
	logger := utils.GetLogger()

	var targets []target.Target
	var err error

	if config.TargetFile != "" {
		logger.Info("Loading targets from file: %s", config.TargetFile)
		targets, err = target.ParseTargetsFromFile(config.TargetFile, config.ResolveDNS)
		if err != nil {
			logger.Fatal("Failed to load targets from file: %v", err)
		}
	} else {
		logger.Debug("Parsing targets: %v", config.Targets)
		targets, err = target.ParseTargets(config.Targets, config.Exclude, config.ResolveDNS)
		if err != nil {
			logger.Fatal("Failed to parse targets: %v", err)
		}
	}

	if len(targets) == 0 {
		logger.Fatal("No valid targets found")
	}

	logger.Info("Loaded %d target(s)", len(targets))

	ports, err := utils.ParsePortRange(config.Ports)
	if err != nil {
		logger.Fatal("Failed to parse ports: %v", err)
	}

	logger.Debug("Scanning %d port(s)", len(ports))

	scanTypes, err := config.GetScanTypes()
	if err != nil {
		logger.Fatal("Failed to get scan types: %v", err)
	}

	for _, st := range scanTypes {
		logger.Info("Scan type: %s", st)
	}

	profile := config.GetTimingProfile()
	logger.Info("Timing profile: %s", profile.Name)

	scanConfig := &scan.ScanConfig{
		ScanTypes:     scanTypes,
		Ports:         ports,
		Timeout:       time.Duration(config.Timeout) * time.Second,
		TimingProfile: profile,
		MaxParallel:   profile.MaxParallel,
	}

	engine := scan.NewEngine(scanConfig)
	defer engine.Close()

	logger.Info("Starting scan at %s", time.Now().Format("2006-01-02 15:04:05"))
	startTime := time.Now()

	results, err := engine.Scan(targets)
	if err != nil {
		logger.Fatal("Scan failed: %v", err)
	}

	endTime := time.Now()
	logger.Info("Scan completed at %s", endTime.Format("2006-01-02 15:04:05"))

	outputMgr := output.NewManager()

	if config.OutputNormal != "" {
		outputMgr.AddOutput(output.FormatNormal, config.OutputNormal)
	}
	if config.OutputJSON != "" {
		outputMgr.AddOutput(output.FormatJSON, config.OutputJSON)
	}

	outputMgr.SetAppend(config.AppendOutput)

	if err := outputMgr.WriteResults(results, startTime, endTime); err != nil {
		logger.Fatal("Failed to write output: %v", err)
	}

	logger.Info("Scan complete")
}

func runInteractiveMode() {
	logger := utils.GetLogger()

	config, err := ui.ShowInteractiveMenu()
	if err != nil {
		logger.Fatal("Menu error: %v", err)
	}

	utils.CheckPrivileges()

	targets, err := target.ParseTargets(config.Targets, nil, true)
	if err != nil {
		logger.Fatal("Failed to parse targets: %v", err)
	}

	logger.Info("Loaded %d target(s)", len(targets))

	ports, err := utils.ParsePortRange(config.Ports)
	if err != nil {
		logger.Fatal("Failed to parse ports: %v", err)
	}

	logger.Debug("Scanning %d port(s)", len(ports))

	timingProfile := timing.GetProfile(config.TimingLevel)

	scanConfig := &scan.ScanConfig{
		ScanTypes:     config.ScanTypes,
		Ports:         ports,
		Timeout:       2 * time.Second,
		TimingProfile: timingProfile,
		MaxParallel:   timingProfile.MaxParallel,
	}

	engine := scan.NewEngine(scanConfig)
	defer engine.Close()

	fmt.Println("\n┌────────────────────────────────────────────────┐")
	fmt.Println("│          Starting Scan                         │")
	fmt.Println("└────────────────────────────────────────────────┘")
	fmt.Printf("\nStarting scan at %s\n", time.Now().Format("2006-01-02 15:04:05"))

	startTime := time.Now()

	results, err := engine.Scan(targets)
	if err != nil {
		logger.Fatal("Scan failed: %v", err)
	}

	endTime := time.Now()

	outputMgr := output.NewManager()

	if config.OutputFile != "" {
		if config.OutputFormat == "json" {
			outputMgr.AddOutput(output.FormatJSON, config.OutputFile)
		} else {
			outputMgr.AddOutput(output.FormatNormal, config.OutputFile)
		}
	}

	if err := outputMgr.WriteResults(results, startTime, endTime); err != nil {
		logger.Fatal("Failed to write output: %v", err)
	}

	fmt.Printf("\nScan completed at %s\n", endTime.Format("2006-01-02 15:04:05"))
	fmt.Println("\nPress Enter to exit...")
	fmt.Scanln()
}
