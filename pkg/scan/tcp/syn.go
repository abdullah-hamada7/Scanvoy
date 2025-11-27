package tcp

import (
	"fmt"
	"math/rand"
	"net"
	"syscall"
	"time"

	"github.com/scanvoy/scanvoy/pkg/raw"
	"github.com/scanvoy/scanvoy/pkg/utils"
)

type ScanResult struct {
	Port   int
	State  string
	Reason string
}

func SYNScan(target net.IP, ports []int, timeout time.Duration) ([]ScanResult, error) {
	if err := utils.RequireRawSocketPrivilege("SYN scan"); err != nil {
		return nil, err
	}

	socket, err := raw.NewRawSocketTCP()
	if err != nil {
		return nil, err
	}
	defer socket.Close()

	socket.SetTimeout(int(timeout.Seconds()))

	results := make([]ScanResult, 0)
	localIP, err := utils.GetLocalIP()
	if err != nil {
		localIP = net.ParseIP("127.0.0.1")
	}

	for _, port := range ports {
		result := scanPortSYN(socket, localIP, target, port, timeout)
		results = append(results, result)
	}

	return results, nil
}

func scanPortSYN(socket *raw.Socket, srcIP, dstIP net.IP, port int, timeout time.Duration) ScanResult {
	srcPort := uint16(30000 + rand.Intn(20000))
	seqNum := rand.Uint32()

	ipHeader := &raw.IPHeader{
		Version:  4,
		IHL:      5,
		TOS:      0,
		Length:   40,
		ID:       uint16(rand.Intn(65535)),
		Flags:    0,
		FragOff:  0,
		TTL:      64,
		Protocol: syscall.IPPROTO_TCP,
		Src:      srcIP,
		Dst:      dstIP,
	}

	tcpHeader := &raw.TCPHeader{
		SrcPort: srcPort,
		DstPort: uint16(port),
		SeqNum:  seqNum,
		AckNum:  0,
		DataOff: 5,
		Flags:   raw.TCPFlagSYN,
		Window:  65535,
		Urgent:  0,
	}

	ipPacket, _ := ipHeader.Marshal()
	tcpPacket, _ := tcpHeader.Marshal(srcIP, dstIP)
	packet := append(ipPacket, tcpPacket...)

	if err := socket.SendTo(packet, dstIP); err != nil {
		return ScanResult{Port: port, State: "error", Reason: err.Error()}
	}

	buffer := make([]byte, 1024)
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		n, _, err := socket.RecvFrom(buffer)
		if err != nil {
			continue
		}

		if n < 40 {
			continue
		}

		ipHdrLen := int((buffer[0] & 0x0f) * 4)
		if n < ipHdrLen+20 {
			continue
		}

		tcpHdr := buffer[ipHdrLen:]
		respSrcPort := uint16(tcpHdr[0])<<8 | uint16(tcpHdr[1])
		respDstPort := uint16(tcpHdr[2])<<8 | uint16(tcpHdr[3])
		flags := tcpHdr[13]

		if respDstPort == srcPort && respSrcPort == uint16(port) {
			if flags&raw.TCPFlagSYN != 0 && flags&raw.TCPFlagACK != 0 {
				return ScanResult{Port: port, State: "open", Reason: "syn-ack"}
			}
			if flags&raw.TCPFlagRST != 0 {
				return ScanResult{Port: port, State: "closed", Reason: "reset"}
			}
		}
	}

	return ScanResult{Port: port, State: "filtered", Reason: "no-response"}
}

func ConnectScan(target net.IP, ports []int, timeout time.Duration) ([]ScanResult, error) {
	results := make([]ScanResult, 0)

	for _, port := range ports {
		result := scanPortConnect(target, port, timeout)
		results = append(results, result)
	}

	return results, nil
}

func scanPortConnect(target net.IP, port int, timeout time.Duration) ScanResult {
	address := fmt.Sprintf("%s:%d", target.String(), port)

	conn, err := net.DialTimeout("tcp", address, timeout)
	if err != nil {
		if netErr, ok := err.(net.Error); ok && netErr.Timeout() {
			return ScanResult{Port: port, State: "filtered", Reason: "timeout"}
		}
		return ScanResult{Port: port, State: "closed", Reason: "conn-refused"}
	}

	conn.Close()
	return ScanResult{Port: port, State: "open", Reason: "syn-ack"}
}

func ACKScan(target net.IP, ports []int, timeout time.Duration) ([]ScanResult, error) {
	if err := utils.RequireRawSocketPrivilege("ACK scan"); err != nil {
		return nil, err
	}

	socket, err := raw.NewRawSocketTCP()
	if err != nil {
		return nil, err
	}
	defer socket.Close()

	socket.SetTimeout(int(timeout.Seconds()))

	results := make([]ScanResult, 0)
	localIP, err := utils.GetLocalIP()
	if err != nil {
		localIP = net.ParseIP("127.0.0.1")
	}

	for _, port := range ports {
		result := scanPortACK(socket, localIP, target, port, timeout)
		results = append(results, result)
	}

	return results, nil
}

func scanPortACK(socket *raw.Socket, srcIP, dstIP net.IP, port int, timeout time.Duration) ScanResult {
	srcPort := uint16(30000 + rand.Intn(20000))

	ipHeader := &raw.IPHeader{
		Version:  4,
		IHL:      5,
		TOS:      0,
		Length:   40,
		ID:       uint16(rand.Intn(65535)),
		Flags:    0,
		FragOff:  0,
		TTL:      64,
		Protocol: syscall.IPPROTO_TCP,
		Src:      srcIP,
		Dst:      dstIP,
	}

	tcpHeader := &raw.TCPHeader{
		SrcPort: srcPort,
		DstPort: uint16(port),
		SeqNum:  0,
		AckNum:  rand.Uint32(),
		DataOff: 5,
		Flags:   raw.TCPFlagACK,
		Window:  1024,
		Urgent:  0,
	}

	ipPacket, _ := ipHeader.Marshal()
	tcpPacket, _ := tcpHeader.Marshal(srcIP, dstIP)
	packet := append(ipPacket, tcpPacket...)

	if err := socket.SendTo(packet, dstIP); err != nil {
		return ScanResult{Port: port, State: "error", Reason: err.Error()}
	}

	buffer := make([]byte, 1024)
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		n, _, err := socket.RecvFrom(buffer)
		if err != nil {
			continue
		}

		if n < 40 {
			continue
		}

		ipHdrLen := int((buffer[0] & 0x0f) * 4)
		if n < ipHdrLen+20 {
			continue
		}

		tcpHdr := buffer[ipHdrLen:]
		respSrcPort := uint16(tcpHdr[0])<<8 | uint16(tcpHdr[1])
		respDstPort := uint16(tcpHdr[2])<<8 | uint16(tcpHdr[3])
		flags := tcpHdr[13]

		if respDstPort == srcPort && respSrcPort == uint16(port) {
			if flags&raw.TCPFlagRST != 0 {
				return ScanResult{Port: port, State: "unfiltered", Reason: "reset"}
			}
		}
	}

	return ScanResult{Port: port, State: "filtered", Reason: "no-response"}
}

func StealthScan(target net.IP, ports []int, timeout time.Duration, scanType string) ([]ScanResult, error) {
	if err := utils.RequireRawSocketPrivilege("stealth scan"); err != nil {
		return nil, err
	}

	socket, err := raw.NewRawSocketTCP()
	if err != nil {
		return nil, err
	}
	defer socket.Close()

	socket.SetTimeout(int(timeout.Seconds()))

	var flags uint8
	switch scanType {
	case "FIN":
		flags = raw.TCPFlagFIN
	case "NULL":
		flags = 0
	case "XMAS":
		flags = raw.TCPFlagFIN | raw.TCPFlagPSH | raw.TCPFlagURG
	default:
		return nil, fmt.Errorf("invalid stealth scan type: %s", scanType)
	}

	results := make([]ScanResult, 0)
	localIP, err := utils.GetLocalIP()
	if err != nil {
		localIP = net.ParseIP("127.0.0.1")
	}

	for _, port := range ports {
		result := scanPortStealth(socket, localIP, target, port, timeout, flags)
		results = append(results, result)
	}

	return results, nil
}

func scanPortStealth(socket *raw.Socket, srcIP, dstIP net.IP, port int, timeout time.Duration, flags uint8) ScanResult {
	srcPort := uint16(30000 + rand.Intn(20000))

	ipHeader := &raw.IPHeader{
		Version:  4,
		IHL:      5,
		TOS:      0,
		Length:   40,
		ID:       uint16(rand.Intn(65535)),
		Flags:    0,
		FragOff:  0,
		TTL:      64,
		Protocol: syscall.IPPROTO_TCP,
		Src:      srcIP,
		Dst:      dstIP,
	}

	tcpHeader := &raw.TCPHeader{
		SrcPort: srcPort,
		DstPort: uint16(port),
		SeqNum:  0,
		AckNum:  0,
		DataOff: 5,
		Flags:   flags,
		Window:  1024,
		Urgent:  0,
	}

	ipPacket, _ := ipHeader.Marshal()
	tcpPacket, _ := tcpHeader.Marshal(srcIP, dstIP)
	packet := append(ipPacket, tcpPacket...)

	if err := socket.SendTo(packet, dstIP); err != nil {
		return ScanResult{Port: port, State: "error", Reason: err.Error()}
	}

	buffer := make([]byte, 1024)
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		n, _, err := socket.RecvFrom(buffer)
		if err != nil {
			continue
		}

		if n < 40 {
			continue
		}

		ipHdrLen := int((buffer[0] & 0x0f) * 4)
		if n < ipHdrLen+20 {
			continue
		}

		tcpHdr := buffer[ipHdrLen:]
		respSrcPort := uint16(tcpHdr[0])<<8 | uint16(tcpHdr[1])
		respDstPort := uint16(tcpHdr[2])<<8 | uint16(tcpHdr[3])
		respFlags := tcpHdr[13]

		if respDstPort == srcPort && respSrcPort == uint16(port) {
			if respFlags&raw.TCPFlagRST != 0 {
				return ScanResult{Port: port, State: "closed", Reason: "reset"}
			}
		}
	}

	return ScanResult{Port: port, State: "open|filtered", Reason: "no-response"}
}
