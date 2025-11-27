package formats

import (
	"encoding/xml"
	"fmt"
	"io"
	"time"

	"github.com/scanvoy/scanvoy/pkg/scan"
)

// XMLFormatter formats scan results as XML (Nmap-compatible)
type XMLFormatter struct{}

// NewXMLFormatter creates a new XML formatter
func NewXMLFormatter() *XMLFormatter {
	return &XMLFormatter{}
}

// XML structure matching Nmap's output
type XMLOutput struct {
	XMLName xml.Name `xml:"nmaprun"`
	Scanner string   `xml:"scanner,attr"`
	Version string   `xml:"version,attr"`
	Start   int64    `xml:"start,attr"`
	Args    string   `xml:"args,attr"`

	ScanInfo XMLScanInfo `xml:"scaninfo"`
	Hosts    []XMLHost   `xml:"host"`
	RunStats XMLRunStats `xml:"runstats"`
}

type XMLScanInfo struct {
	Type     string `xml:"type,attr"`
	Protocol string `xml:"protocol,attr"`
	NumPorts int    `xml:"numservices,attr"`
}

type XMLHost struct {
	StartTime int64        `xml:"starttime,attr"`
	EndTime   int64        `xml:"endtime,attr"`
	Address   XMLAddress   `xml:"address"`
	Hostnames XMLHostnames `xml:"hostnames"`
	Ports     XMLPorts     `xml:"ports"`
	Status    XMLStatus    `xml:"status"`
}

type XMLAddress struct {
	Addr     string `xml:"addr,attr"`
	AddrType string `xml:"addrtype,attr"`
}

type XMLHostnames struct {
	Hostname []XMLHostname `xml:"hostname"`
}

type XMLHostname struct {
	Name string `xml:"name,attr"`
	Type string `xml:"type,attr"`
}

type XMLStatus struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type XMLPorts struct {
	Port []XMLPort `xml:"port"`
}

type XMLPort struct {
	Protocol string       `xml:"protocol,attr"`
	PortID   int          `xml:"portid,attr"`
	State    XMLPortState `xml:"state"`
}

type XMLPortState struct {
	State  string `xml:"state,attr"`
	Reason string `xml:"reason,attr"`
}

type XMLRunStats struct {
	Finished XMLFinished  `xml:"finished"`
	Hosts    XMLHostStats `xml:"hosts"`
}

type XMLFinished struct {
	Time    int64   `xml:"time,attr"`
	Elapsed float64 `xml:"elapsed,attr"`
}

type XMLHostStats struct {
	Up    int `xml:"up,attr"`
	Down  int `xml:"down,attr"`
	Total int `xml:"total,attr"`
}

// Format formats the scan results as XML
func (f *XMLFormatter) Format(w io.Writer, results []scan.HostResult, startTime, endTime time.Time) error {
	xmlOut := XMLOutput{
		Scanner: "scanvoy",
		Version: "1.0.0",
		Start:   startTime.Unix(),
		Args:    "scanvoy", // Could be enhanced with actual args
		ScanInfo: XMLScanInfo{
			Type:     "syn",
			Protocol: "tcp",
			NumPorts: f.countPorts(results),
		},
		Hosts: make([]XMLHost, 0),
		RunStats: XMLRunStats{
			Finished: XMLFinished{
				Time:    endTime.Unix(),
				Elapsed: endTime.Sub(startTime).Seconds(),
			},
			Hosts: XMLHostStats{
				Up:    len(results),
				Down:  0,
				Total: len(results),
			},
		},
	}

	// Convert results to XML format
	for _, result := range results {
		host := XMLHost{
			StartTime: startTime.Unix(),
			EndTime:   endTime.Unix(),
			Address: XMLAddress{
				Addr:     result.IP.String(),
				AddrType: "ipv4",
			},
			Status: XMLStatus{
				State:  result.Status,
				Reason: "user-set",
			},
			Ports: XMLPorts{
				Port: make([]XMLPort, 0),
			},
		}

		// Add hostname if present
		if result.Host != "" && result.Host != result.IP.String() {
			host.Hostnames.Hostname = []XMLHostname{
				{
					Name: result.Host,
					Type: "user",
				},
			}
		}

		// Add ports
		for _, port := range result.Ports {
			host.Ports.Port = append(host.Ports.Port, XMLPort{
				Protocol: "tcp",
				PortID:   port.Port,
				State: XMLPortState{
					State:  port.State,
					Reason: port.Reason,
				},
			})
		}

		xmlOut.Hosts = append(xmlOut.Hosts, host)
	}

	// Write XML header
	fmt.Fprintf(w, "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n")
	fmt.Fprintf(w, "<!DOCTYPE nmaprun>\n")
	fmt.Fprintf(w, "<?xml-stylesheet href=\"file:///usr/share/nmap/nmap.xsl\" type=\"text/xsl\"?>\n")

	// Marshal and write
	encoder := xml.NewEncoder(w)
	encoder.Indent("", "  ")
	if err := encoder.Encode(xmlOut); err != nil {
		return err
	}

	fmt.Fprintf(w, "\n")
	return nil
}

func (f *XMLFormatter) countPorts(results []scan.HostResult) int {
	count := 0
	for _, result := range results {
		count += len(result.Ports)
	}
	return count
}
