package formats

import (
	"encoding/json"
	"io"
	"time"

	"github.com/scanvoy/scanvoy/pkg/scan"
)

type JSONFormatter struct{}

type JSONOutput struct {
	StartTime string           `json:"start_time"`
	EndTime   string           `json:"end_time"`
	Duration  float64          `json:"duration_seconds"`
	Results   []JSONHostResult `json:"results"`
	Summary   JSONSummary      `json:"summary"`
}

type JSONHostResult struct {
	IP     string         `json:"ip"`
	Host   string         `json:"host,omitempty"`
	Status string         `json:"status"`
	Ports  []JSONPortInfo `json:"ports"`
}

type JSONPortInfo struct {
	Port   int    `json:"port"`
	State  string `json:"state"`
	Reason string `json:"reason"`
}

type JSONSummary struct {
	TotalHosts    int `json:"total_hosts"`
	TotalPorts    int `json:"total_ports_scanned"`
	OpenPorts     int `json:"open_ports"`
	ClosedPorts   int `json:"closed_ports"`
	FilteredPorts int `json:"filtered_ports"`
}

func NewJSONFormatter() *JSONFormatter {
	return &JSONFormatter{}
}

func (f *JSONFormatter) Format(w io.Writer, results []scan.HostResult, startTime, endTime time.Time) error {
	output := JSONOutput{
		StartTime: startTime.Format(time.RFC3339),
		EndTime:   endTime.Format(time.RFC3339),
		Duration:  endTime.Sub(startTime).Seconds(),
		Results:   make([]JSONHostResult, 0),
	}

	openPorts := 0
	closedPorts := 0
	filteredPorts := 0
	totalPorts := 0

	for _, result := range results {
		hostResult := JSONHostResult{
			IP:     result.IP.String(),
			Host:   result.Host,
			Status: result.Status,
			Ports:  make([]JSONPortInfo, 0),
		}

		for _, port := range result.Ports {
			hostResult.Ports = append(hostResult.Ports, JSONPortInfo{
				Port:   port.Port,
				State:  port.State,
				Reason: port.Reason,
			})

			totalPorts++
			switch port.State {
			case "open":
				openPorts++
			case "closed":
				closedPorts++
			case "filtered", "open|filtered":
				filteredPorts++
			}
		}

		output.Results = append(output.Results, hostResult)
	}

	output.Summary = JSONSummary{
		TotalHosts:    len(results),
		TotalPorts:    totalPorts,
		OpenPorts:     openPorts,
		ClosedPorts:   closedPorts,
		FilteredPorts: filteredPorts,
	}

	encoder := json.NewEncoder(w)
	encoder.SetIndent("", "  ")
	return encoder.Encode(output)
}
