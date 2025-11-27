package formats

import (
	"fmt"
	"io"
	"sort"
	"strings"
	"time"

	"github.com/scanvoy/scanvoy/pkg/scan"
)

type NormalFormatter struct{}

func NewNormalFormatter() *NormalFormatter {
	return &NormalFormatter{}
}

func (f *NormalFormatter) Format(w io.Writer, results []scan.HostResult, startTime, endTime time.Time) error {
	fmt.Fprintf(w, "Starting Scanvoy scan at %s\n", startTime.Format("2006-01-02 15:04:05"))
	fmt.Fprintf(w, "\n")

	for _, result := range results {
		f.formatHost(w, result)
	}

	duration := endTime.Sub(startTime)
	fmt.Fprintf(w, "\nScanvoy scan completed in %.2f seconds\n", duration.Seconds())
	fmt.Fprintf(w, "Scanned %d hosts\n", len(results))

	totalPorts := 0
	openPorts := 0
	for _, result := range results {
		totalPorts += len(result.Ports)
		for _, port := range result.Ports {
			if port.State == "open" {
				openPorts++
			}
		}
	}

	fmt.Fprintf(w, "Found %d open ports out of %d total ports scanned\n", openPorts, totalPorts)

	return nil
}

func (f *NormalFormatter) formatHost(w io.Writer, result scan.HostResult) {
	header := fmt.Sprintf("Scan report for %s", result.IP.String())
	if result.Host != "" && result.Host != result.IP.String() {
		header += fmt.Sprintf(" (%s)", result.Host)
	}
	fmt.Fprintf(w, "%s\n", header)
	fmt.Fprintf(w, "Host is %s\n", result.Status)

	if len(result.Ports) == 0 {
		fmt.Fprintf(w, "No ports scanned or all ports filtered\n\n")
		return
	}

	sort.Slice(result.Ports, func(i, j int) bool {
		return result.Ports[i].Port < result.Ports[j].Port
	})

	fmt.Fprintf(w, "PORT      STATE         REASON\n")

	for _, port := range result.Ports {
		if port.State == "open" || port.State == "closed" || strings.Contains(port.State, "filtered") {
			fmt.Fprintf(w, "%-9d %-13s %s\n", port.Port, port.State, port.Reason)
		}
	}

	fmt.Fprintf(w, "\n")
}
