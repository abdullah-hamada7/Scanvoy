package udp

import (
	"encoding/binary"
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

func UDPScan(target net.IP, ports []int, timeout time.Duration) ([]ScanResult, error) {
	socket, err := raw.NewRawSocketUDP()
	if err != nil {
		return nil, err
	}
	defer socket.Close()

	icmpSocket, err := raw.NewRawSocketICMP()
	if err != nil {
		return nil, err
	}
	defer icmpSocket.Close()

	icmpSocket.SetTimeout(int(timeout.Seconds()))

	results := make([]ScanResult, 0)
	localIP, err := utils.GetLocalIP()
	if err != nil {
		localIP = net.ParseIP("127.0.0.1")
	}

	for _, port := range ports {
		result := scanPortUDP(socket, icmpSocket, localIP, target, port, timeout)
		results = append(results, result)
	}

	return results, nil
}

func scanPortUDP(udpSocket, icmpSocket *raw.Socket, srcIP, dstIP net.IP, port int, timeout time.Duration) ScanResult {
	srcPort := uint16(30000 + rand.Intn(20000))

	payload := getUDPProbe(port)

	ipHeader := &raw.IPHeader{
		Version:  4,
		IHL:      5,
		TOS:      0,
		Length:   uint16(20 + 8 + len(payload)),
		ID:       uint16(rand.Intn(65535)),
		Flags:    0,
		FragOff:  0,
		TTL:      64,
		Protocol: syscall.IPPROTO_UDP,
		Src:      srcIP,
		Dst:      dstIP,
	}

	udpHeader := &raw.UDPHeader{
		SrcPort: srcPort,
		DstPort: uint16(port),
	}

	ipPacket, _ := ipHeader.Marshal()
	udpPacket, _ := udpHeader.Marshal(srcIP, dstIP, payload)
	packet := append(ipPacket, udpPacket...)

	if err := udpSocket.SendTo(packet, dstIP); err != nil {
		return ScanResult{Port: port, State: "error", Reason: err.Error()}
	}

	buffer := make([]byte, 1024)
	deadline := time.Now().Add(timeout)

	for time.Now().Before(deadline) {
		n, _, err := icmpSocket.RecvFrom(buffer)
		if err != nil {
			continue
		}

		if n < 28 {
			continue
		}

		ipHdrLen := int((buffer[0] & 0x0f) * 4)
		if n < ipHdrLen+8 {
			continue
		}

		icmpHdr := buffer[ipHdrLen:]
		icmpType := icmpHdr[0]
		icmpCode := icmpHdr[1]

		if icmpType == 3 {
			if icmpCode == 3 {
				return ScanResult{Port: port, State: "closed", Reason: "port-unreachable"}
			}
			if icmpCode == 1 || icmpCode == 2 || icmpCode == 9 || icmpCode == 10 || icmpCode == 13 {
				return ScanResult{Port: port, State: "filtered", Reason: fmt.Sprintf("icmp-unreachable-%d", icmpCode)}
			}
		}
	}

	return ScanResult{Port: port, State: "open|filtered", Reason: "no-response"}
}

func getUDPProbe(port int) []byte {
	switch port {
	case 53:
		return buildDNSQuery()
	case 161, 162:
		return buildSNMPQuery()
	case 123:
		return buildNTPQuery()
	default:
		return []byte{}
	}
}

func buildDNSQuery() []byte {
	query := make([]byte, 12+5+6)

	binary.BigEndian.PutUint16(query[0:2], uint16(rand.Intn(65535)))
	binary.BigEndian.PutUint16(query[2:4], 0x0100)
	binary.BigEndian.PutUint16(query[4:6], 1)
	binary.BigEndian.PutUint16(query[6:8], 0)
	binary.BigEndian.PutUint16(query[8:10], 0)
	binary.BigEndian.PutUint16(query[10:12], 0)

	query[12] = 7
	copy(query[13:20], "version")
	query[20] = 4
	copy(query[21:25], "bind")
	query[25] = 0

	binary.BigEndian.PutUint16(query[26:28], 16)
	binary.BigEndian.PutUint16(query[28:30], 3)

	return query[:30]
}

func buildSNMPQuery() []byte {
	return []byte{
		0x30, 0x26, 0x02, 0x01, 0x01, 0x04, 0x06, 0x70,
		0x75, 0x62, 0x6c, 0x69, 0x63, 0xa0, 0x19, 0x02,
		0x04, 0x71, 0xb4, 0xb5, 0x68, 0x02, 0x01, 0x00,
		0x02, 0x01, 0x00, 0x30, 0x0b, 0x30, 0x09, 0x06,
		0x05, 0x2b, 0x06, 0x01, 0x02, 0x01, 0x05, 0x00,
	}
}

func buildNTPQuery() []byte {
	ntp := make([]byte, 48)
	ntp[0] = 0x1B
	return ntp
}
