package scan

import (
	"context"
	"fmt"
	"net"
	"sync"
	"time"

	"github.com/scanvoy/scanvoy/pkg/scan/tcp"
	"github.com/scanvoy/scanvoy/pkg/scan/udp"
	"github.com/scanvoy/scanvoy/pkg/target"
	"github.com/scanvoy/scanvoy/pkg/timing"
	"github.com/scanvoy/scanvoy/pkg/utils"
)

type ScanType string

const (
	ScanTypeSYN     ScanType = "SYN"
	ScanTypeConnect ScanType = "CONNECT"
	ScanTypeACK     ScanType = "ACK"
	ScanTypeFIN     ScanType = "FIN"
	ScanTypeNULL    ScanType = "NULL"
	ScanTypeXMAS    ScanType = "XMAS"
	ScanTypeWindow  ScanType = "WINDOW"
	ScanTypeUDP     ScanType = "UDP"
)

type PortState struct {
	Port   int
	State  string
	Reason string
}

type HostResult struct {
	IP     net.IP
	Host   string
	Ports  []PortState
	Status string
}

type ScanConfig struct {
	ScanTypes     []ScanType
	Ports         []int
	Timeout       time.Duration
	TimingProfile timing.Profile
	MaxParallel   int
}

type Engine struct {
	config  *ScanConfig
	limiter *timing.RateLimiter
	logger  *utils.Logger
}

func NewEngine(config *ScanConfig) *Engine {
	limiter := timing.NewRateLimiter(
		config.TimingProfile.MaxRate,
		config.TimingProfile.ScanDelay,
	)

	return &Engine{
		config:  config,
		limiter: limiter,
		logger:  utils.GetLogger(),
	}
}

func (e *Engine) Scan(targets []target.Target) ([]HostResult, error) {
	results := make([]HostResult, 0)
	resultsChan := make(chan HostResult, len(targets))

	ctx := context.Background()
	sem := make(chan struct{}, e.config.MaxParallel)

	var wg sync.WaitGroup

	for _, tgt := range targets {
		wg.Add(1)
		go func(t target.Target) {
			defer wg.Done()

			sem <- struct{}{}
			defer func() { <-sem }()

			result := e.scanHost(ctx, t)
			resultsChan <- result
		}(tgt)
	}

	go func() {
		wg.Wait()
		close(resultsChan)
	}()

	for result := range resultsChan {
		results = append(results, result)
	}

	return results, nil
}

func (e *Engine) scanHost(ctx context.Context, tgt target.Target) HostResult {
	result := HostResult{
		IP:     tgt.IP,
		Host:   tgt.Hostname,
		Ports:  make([]PortState, 0),
		Status: "up",
	}

	allPorts := make(map[int]*PortState)

	for _, scanType := range e.config.ScanTypes {
		e.logger.Debug("Running %s scan on %s", scanType, tgt.IP.String())

		var scanResults interface{}
		var err error

		switch scanType {
		case ScanTypeSYN:
			scanResults, err = tcp.SYNScan(tgt.IP, e.config.Ports, e.config.Timeout)
		case ScanTypeConnect:
			scanResults, err = tcp.ConnectScan(tgt.IP, e.config.Ports, e.config.Timeout)
		case ScanTypeACK:
			scanResults, err = tcp.ACKScan(tgt.IP, e.config.Ports, e.config.Timeout)
		case ScanTypeFIN:
			scanResults, err = tcp.StealthScan(tgt.IP, e.config.Ports, e.config.Timeout, "FIN")
		case ScanTypeNULL:
			scanResults, err = tcp.StealthScan(tgt.IP, e.config.Ports, e.config.Timeout, "NULL")
		case ScanTypeXMAS:
			scanResults, err = tcp.StealthScan(tgt.IP, e.config.Ports, e.config.Timeout, "XMAS")
		case ScanTypeWindow:
			scanResults, err = tcp.WindowScan(tgt.IP, e.config.Ports, e.config.Timeout)
		case ScanTypeUDP:
			scanResults, err = udp.UDPScan(tgt.IP, e.config.Ports, e.config.Timeout)
		default:
			e.logger.Warn("Unknown scan type: %s", scanType)
			continue
		}

		if err != nil {
			e.logger.Error("Scan error for %s: %v", tgt.IP.String(), err)
			continue
		}

		e.mergeResults(allPorts, scanResults)
	}

	for _, portState := range allPorts {
		result.Ports = append(result.Ports, *portState)
	}

	return result
}

func (e *Engine) mergeResults(allPorts map[int]*PortState, scanResults interface{}) {
	switch results := scanResults.(type) {
	case []tcp.ScanResult:
		for _, r := range results {
			if existing, ok := allPorts[r.Port]; ok {
				if r.State == "open" || (r.State != "closed" && existing.State == "closed") {
					existing.State = r.State
					existing.Reason = r.Reason
				}
			} else {
				allPorts[r.Port] = &PortState{
					Port:   r.Port,
					State:  r.State,
					Reason: r.Reason,
				}
			}
		}
	case []udp.ScanResult:
		for _, r := range results {
			if existing, ok := allPorts[r.Port]; ok {
				if r.State == "open" || (r.State != "closed" && existing.State == "closed") {
					existing.State = r.State
					existing.Reason = r.Reason
				}
			} else {
				allPorts[r.Port] = &PortState{
					Port:   r.Port,
					State:  r.State,
					Reason: r.Reason,
				}
			}
		}
	}
}

func (e *Engine) Close() {
	if e.limiter != nil {
		e.limiter.Close()
	}
}

func ParseScanType(s string) (ScanType, error) {
	switch s {
	case "sS", "syn":
		return ScanTypeSYN, nil
	case "sT", "connect":
		return ScanTypeConnect, nil
	case "sA", "ack":
		return ScanTypeACK, nil
	case "sF", "fin":
		return ScanTypeFIN, nil
	case "sN", "null":
		return ScanTypeNULL, nil
	case "sX", "xmas":
		return ScanTypeXMAS, nil
	case "sW", "window":
		return ScanTypeWindow, nil
	case "sU", "udp":
		return ScanTypeUDP, nil
	default:
		return "", fmt.Errorf("unknown scan type: %s", s)
	}
}
