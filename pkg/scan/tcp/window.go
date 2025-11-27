package tcp

import (
	"encoding/binary"
	"math/rand"
	"net"
	"syscall"
	"time"

	"github.com/scanvoy/scanvoy/pkg/raw"
	"github.com/scanvoy/scanvoy/pkg/utils"
)

// WindowScan performs TCP Window scan
// Examines TCP Window field in RST packets to determine open/closed ports
func WindowScan(target net.IP, ports []int, timeout time.Duration) ([]ScanResult, error) {
	if !utils.HasRawSocketPrivilege() {
		return nil, utils.NewPrivilegeError("TCP Window scan requires root or CAP_NET_RAW")
	}

	socket, err := raw.NewRawSocketTCP()
	if err != nil {
		return nil, err
	}
	defer socket.Close()

	localIP, err := raw.GetLocalIP(target)
	if err != nil {
		return nil, err
	}

	results := make([]ScanResult, 0, len(ports))
	for _, port := range ports {
		result := scanPortWindow(socket, localIP, target, port, timeout)
		results = append(results, result)
	}

	return results, nil
}

func scanPortWindow(socket *raw.Socket, srcIP, dstIP net.IP, port int, timeout time.Duration) ScanResult {
	srcPort := uint16(30000 + rand.Intn(20000))

	// Send ACK packet (unusual, should trigger RST)
	ipHeader := &raw.IPHeader{
		Version:  4,
		IHL:      5,
		Protocol: syscall.IPPROTO_TCP,
		TTL:      64,
		Src:      srcIP,
		Dst:      dstIP,
	}

	tcpHeader := &raw.TCPHeader{
		SrcPort: srcPort,
		DstPort: uint16(port),
		SeqNum:  rand.Uint32(),
		AckNum:  0,
		DataOff: 5,
		Flags:   raw.TCPFlagACK,
		Window:  1024,
	}

	ipPacket, _ := ipHeader.Marshal()
	tcpPacket, _ := tcpHeader.Marshal(srcIP, dstIP)
	packet := append(ipPacket, tcpPacket...)

	err := socket.SendTo(packet, dstIP)
	if err != nil {
		return ScanResult{
			Port:   port,
			State:  "unknown",
			Reason: "send-failed",
		}
	}

	// Wait for RST response
	socket.SetTimeout(int(timeout.Seconds()))
	buffer := make([]byte, 4096)
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		n, _, err := socket.RecvFrom(buffer)
		if err != nil {
			break
		}

		if n < 40 {
			continue
		}

		// Parse IP header
		ipHeaderLen := int(buffer[0]&0x0F) * 4
		if n < ipHeaderLen+20 {
			continue
		}

		// Check if TCP
		protocol := buffer[9]
		if protocol != 6 {
			continue
		}

		tcpData := buffer[ipHeaderLen:]
		dstPortResp := binary.BigEndian.Uint16(tcpData[0:2])
		srcPortResp := binary.BigEndian.Uint16(tcpData[2:4])

		if srcPortResp != uint16(port) || dstPortResp != srcPort {
			continue
		}

		flags := tcpData[13]

		// Check for RST flag
		if flags&raw.TCPFlagRST != 0 {
			// Examine window field (bytes 14-15)
			windowSize := binary.BigEndian.Uint16(tcpData[14:16])

			if windowSize > 0 {
				// Non-zero window = open port
				return ScanResult{
					Port:   port,
					State:  "open",
					Reason: "window-response",
				}
			} else {
				// Zero window = closed port
				return ScanResult{
					Port:   port,
					State:  "closed",
					Reason: "window-zero",
				}
			}
		}
	}

	return ScanResult{
		Port:   port,
		State:  "filtered",
		Reason: "no-response",
	}
}
