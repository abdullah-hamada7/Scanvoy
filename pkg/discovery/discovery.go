package discovery

import (
	"fmt"
	"net"
	"time"

	"github.com/scanvoy/scanvoy/pkg/raw"
	"github.com/scanvoy/scanvoy/pkg/timing"
)

// ProbeType represents type of host discovery probe
type ProbeType string

const (
	ProbeICMPEcho      ProbeType = "ICMP_ECHO"
	ProbeICMPTimestamp ProbeType = "ICMP_TIMESTAMP"
	ProbeICMPNetmask   ProbeType = "ICMP_NETMASK"
	ProbeARP           ProbeType = "ARP"
	ProbeTCPSYN        ProbeType = "TCP_SYN"
	ProbeTCPACK        ProbeType = "TCP_ACK"
	ProbeUDP           ProbeType = "UDP"
)

// DiscoveryConfig holds host discovery configuration
type DiscoveryConfig struct {
	ProbeTypes  []ProbeType
	Ports       []int // For TCP/UDP probes
	Timeout     time.Duration
	MaxRetries  int
	RateLimiter *timing.RateLimiter
}

// HostResult represents discovery result for a host
type HostResult struct {
	IP      net.IP
	IsUp    bool
	Latency time.Duration
	Method  ProbeType
	Error   error
}

// DiscoveryEngine performs host discovery
type DiscoveryEngine struct {
	config *DiscoveryConfig
}

// NewDiscoveryEngine creates a new discovery engine
func NewDiscoveryEngine(config *DiscoveryConfig) *DiscoveryEngine {
	return &DiscoveryEngine{
		config: config,
	}
}

// DiscoverHosts performs host discovery on target IPs
func (e *DiscoveryEngine) DiscoverHosts(targets []net.IP) ([]HostResult, error) {
	results := make([]HostResult, 0, len(targets))

	for _, target := range targets {
		result := e.probeHost(target)
		results = append(results, result)
	}

	return results, nil
}

// probeHost tries multiple probe types until host responds
func (e *DiscoveryEngine) probeHost(target net.IP) HostResult {
	for _, probeType := range e.config.ProbeTypes {
		if e.config.RateLimiter != nil {
			e.config.RateLimiter.Wait()
		}

		start := time.Now()
		isUp, err := e.sendProbe(target, probeType)
		latency := time.Since(start)

		if isUp {
			return HostResult{
				IP:      target,
				IsUp:    true,
				Latency: latency,
				Method:  probeType,
			}
		}

		if err != nil {
			return HostResult{
				IP:    target,
				IsUp:  false,
				Error: err,
			}
		}
	}

	// No probe succeeded
	return HostResult{
		IP:   target,
		IsUp: false,
	}
}

// sendProbe sends a specific probe type
func (e *DiscoveryEngine) sendProbe(target net.IP, probeType ProbeType) (bool, error) {
	switch probeType {
	case ProbeICMPEcho:
		return e.icmpEchoProbe(target)
	case ProbeICMPTimestamp:
		return e.icmpTimestampProbe(target)
	case ProbeICMPNetmask:
		return e.icmpNetmaskProbe(target)
	case ProbeARP:
		return e.arpProbe(target)
	case ProbeTCPSYN:
		return e.tcpSYNProbe(target)
	case ProbeTCPACK:
		return e.tcpACKProbe(target)
	case ProbeUDP:
		return e.udpProbe(target)
	default:
		return false, fmt.Errorf("unknown probe type: %s", probeType)
	}
}

// icmpEchoProbe sends ICMP Echo request
func (e *DiscoveryEngine) icmpEchoProbe(target net.IP) (bool, error) {
	socket, err := raw.NewRawSocketICMP()
	if err != nil {
		return false, err
	}
	defer socket.Close()

	// Build ICMP Echo packet
	icmpHeader := &raw.ICMPHeader{
		Type:     8, // Echo request
		Code:     0,
		ID:       uint16(12345),
		Sequence: uint16(1),
	}

	packet, err := icmpHeader.Marshal()
	if err != nil {
		return false, err
	}

	// Send packet
	err = socket.SendTo(packet, target)
	if err != nil {
		return false, err
	}

	// Wait for reply
	socket.SetTimeout(e.config.Timeout)
	buffer := make([]byte, 1024)
	n, _, err := socket.RecvFrom(buffer)
	if err != nil {
		return false, nil // Timeout or no response
	}

	// Check if it's an echo reply (type 0)
	if n >= 20 && buffer[20] == 0 {
		return true, nil
	}

	return false, nil
}

// icmpTimestampProbe sends ICMP Timestamp request
func (e *DiscoveryEngine) icmpTimestampProbe(target net.IP) (bool, error) {
	socket, err := raw.NewRawSocketICMP()
	if err != nil {
		return false, err
	}
	defer socket.Close()

	// Build ICMP Timestamp packet
	icmpHeader := &raw.ICMPHeader{
		Type:     13, // Timestamp request
		Code:     0,
		ID:       uint16(12345),
		Sequence: uint16(1),
	}

	packet, err := icmpHeader.Marshal()
	if err != nil {
		return false, err
	}

	// Add timestamp payload (12 bytes of zeros)
	packet = append(packet, make([]byte, 12)...)

	err = socket.SendTo(packet, target)
	if err != nil {
		return false, err
	}

	socket.SetTimeout(e.config.Timeout)
	buffer := make([]byte, 1024)
	n, _, err := socket.RecvFrom(buffer)
	if err != nil {
		return false, nil
	}

	// Check for timestamp reply (type 14)
	if n >= 20 && buffer[20] == 14 {
		return true, nil
	}

	return false, nil
}

// icmpNetmaskProbe sends ICMP Address Mask request
func (e *DiscoveryEngine) icmpNetmaskProbe(target net.IP) (bool, error) {
	socket, err := raw.NewRawSocketICMP()
	if err != nil {
		return false, err
	}
	defer socket.Close()

	icmpHeader := &raw.ICMPHeader{
		Type:     17, // Address mask request
		Code:     0,
		ID:       uint16(12345),
		Sequence: uint16(1),
	}

	packet, err := icmpHeader.Marshal()
	if err != nil {
		return false, err
	}

	// Add 4 bytes for address mask
	packet = append(packet, make([]byte, 4)...)

	err = socket.SendTo(packet, target)
	if err != nil {
		return false, err
	}

	socket.SetTimeout(e.config.Timeout)
	buffer := make([]byte, 1024)
	n, _, err := socket.RecvFrom(buffer)
	if err != nil {
		return false, nil
	}

	// Check for address mask reply (type 18)
	if n >= 20 && buffer[20] == 18 {
		return true, nil
	}

	return false, nil
}

// arpProbe sends ARP request (only works on local network)
func (e *DiscoveryEngine) arpProbe(target net.IP) (bool, error) {
	// ARP only works for IPv4 on local network
	if target.To4() == nil {
		return false, fmt.Errorf("ARP only works with IPv4")
	}

	// TODO: Implement ARP probe using raw Ethernet frames
	// This requires more complex setup and may need external libraries
	// For now, return not implemented
	return false, fmt.Errorf("ARP probe not yet implemented")
}

// tcpSYNProbe sends TCP SYN to common ports
func (e *DiscoveryEngine) tcpSYNProbe(target net.IP) (bool, error) {
	// Try common ports
	ports := e.config.Ports
	if len(ports) == 0 {
		ports = []int{80, 443} // Default ports
	}

	for _, port := range ports {
		isUp, err := e.tcpProbe(target, port, raw.TCPFlagSYN)
		if isUp {
			return true, nil
		}
		if err != nil {
			continue
		}
	}

	return false, nil
}

// tcpACKProbe sends TCP ACK to common ports
func (e *DiscoveryEngine) tcpACKProbe(target net.IP) (bool, error) {
	ports := e.config.Ports
	if len(ports) == 0 {
		ports = []int{80, 443}
	}

	for _, port := range ports {
		isUp, err := e.tcpProbe(target, port, raw.TCPFlagACK)
		if isUp {
			return true, nil
		}
		if err != nil {
			continue
		}
	}

	return false, nil
}

// tcpProbe sends TCP probe with specified flags
func (e *DiscoveryEngine) tcpProbe(target net.IP, port int, flags uint8) (bool, error) {
	socket, err := raw.NewRawSocketTCP()
	if err != nil {
		return false, err
	}
	defer socket.Close()

	// Get local IP
	localIP, err := raw.GetLocalIP(target)
	if err != nil {
		return false, err
	}

	// Build TCP packet
	tcpHeader := &raw.TCPHeader{
		SrcPort: uint16(30000 + port%10000),
		DstPort: uint16(port),
		SeqNum:  12345,
		Flags:   flags,
		Window:  65535,
	}

	ipHeader := &raw.IPHeader{
		Version:  4,
		IHL:      5,
		Protocol: 6, // TCP
		TTL:      64,
		Src:      localIP,
		Dst:      target,
	}

	ipPacket, _ := ipHeader.Marshal()
	tcpPacket, _ := tcpHeader.Marshal(localIP, target)
	packet := append(ipPacket, tcpPacket...)

	err = socket.SendTo(packet, target)
	if err != nil {
		return false, err
	}

	// Wait for any response
	socket.SetTimeout(e.config.Timeout)
	buffer := make([]byte, 1024)
	_, _, err = socket.RecvFrom(buffer)
	if err != nil {
		return false, nil // Timeout
	}

	// Any response means host is up
	return true, nil
}

// udpProbe sends UDP to common ports
func (e *DiscoveryEngine) udpProbe(target net.IP) (bool, error) {
	ports := e.config.Ports
	if len(ports) == 0 {
		ports = []int{53, 161} // DNS, SNMP
	}

	for _, port := range ports {
		socket, err := raw.NewRawSocketUDP()
		if err != nil {
			return false, err
		}
		defer socket.Close()

		// Send empty UDP packet
		localIP, _ := raw.GetLocalIP(target)
		udpHeader := &raw.UDPHeader{
			SrcPort: uint16(30000 + port%10000),
			DstPort: uint16(port),
		}

		ipHeader := &raw.IPHeader{
			Version:  4,
			IHL:      5,
			Protocol: 17, // UDP
			TTL:      64,
			Src:      localIP,
			Dst:      target,
		}

		ipPacket, _ := ipHeader.Marshal()
		udpPacket, _ := udpHeader.Marshal(localIP, target, []byte{})
		packet := append(ipPacket, udpPacket...)

		err = socket.SendTo(packet, target)
		if err != nil {
			continue
		}

		// Wait for ICMP unreachable or UDP response
		socket.SetTimeout(e.config.Timeout)
		buffer := make([]byte, 1024)
		_, _, err = socket.RecvFrom(buffer)
		if err == nil {
			// Got response - host is up
			return true, nil
		}
	}

	return false, nil
}
