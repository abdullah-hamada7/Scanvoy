package raw

import (
	"encoding/binary"
	"fmt"
	"net"
	"syscall"

	"github.com/scanvoy/scanvoy/pkg/utils"
)

type Socket struct {
	fd   int
	addr syscall.Sockaddr
}

func NewRawSocket(proto int) (*Socket, error) {
	if err := utils.RequireRawSocketPrivilege("raw socket creation"); err != nil {
		return nil, err
	}

	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_RAW, proto)
	if err != nil {
		return nil, utils.NewNetworkError("failed to create raw socket", err)
	}

	if err := syscall.SetsockoptInt(fd, syscall.IPPROTO_IP, syscall.IP_HDRINCL, 1); err != nil {
		syscall.Close(fd)
		return nil, utils.NewNetworkError("failed to set IP_HDRINCL", err)
	}

	return &Socket{fd: fd}, nil
}

func NewRawSocketICMP() (*Socket, error) {
	return NewRawSocket(syscall.IPPROTO_ICMP)
}

func NewRawSocketTCP() (*Socket, error) {
	return NewRawSocket(syscall.IPPROTO_TCP)
}

func NewRawSocketUDP() (*Socket, error) {
	return NewRawSocket(syscall.IPPROTO_UDP)
}

func (s *Socket) SendTo(packet []byte, addr net.IP) error {
	sockAddr := &syscall.SockaddrInet4{}
	copy(sockAddr.Addr[:], addr.To4())

	return syscall.Sendto(s.fd, packet, 0, sockAddr)
}

func (s *Socket) RecvFrom(buffer []byte) (int, net.IP, error) {
	n, from, err := syscall.Recvfrom(s.fd, buffer, 0)
	if err != nil {
		return 0, nil, err
	}

	var ip net.IP
	switch addr := from.(type) {
	case *syscall.SockaddrInet4:
		ip = net.IPv4(addr.Addr[0], addr.Addr[1], addr.Addr[2], addr.Addr[3])
	case *syscall.SockaddrInet6:
		ip = net.IP(addr.Addr[:])
	}

	return n, ip, nil
}

func (s *Socket) SetTimeout(seconds int) error {
	tv := syscall.Timeval{
		Sec:  int64(seconds),
		Usec: 0,
	}
	return syscall.SetsockoptTimeval(s.fd, syscall.SOL_SOCKET, syscall.SO_RCVTIMEO, &tv)
}

func (s *Socket) Close() error {
	if s.fd >= 0 {
		return syscall.Close(s.fd)
	}
	return nil
}

type IPHeader struct {
	Version  uint8
	IHL      uint8
	TOS      uint8
	Length   uint16
	ID       uint16
	Flags    uint8
	FragOff  uint16
	TTL      uint8
	Protocol uint8
	Checksum uint16
	Src      net.IP
	Dst      net.IP
}

func (h *IPHeader) Marshal() ([]byte, error) {
	if len(h.Src) != 4 || len(h.Dst) != 4 {
		return nil, fmt.Errorf("invalid IP address length")
	}

	b := make([]byte, 20)
	b[0] = (h.Version << 4) | h.IHL
	b[1] = h.TOS
	binary.BigEndian.PutUint16(b[2:4], h.Length)
	binary.BigEndian.PutUint16(b[4:6], h.ID)
	binary.BigEndian.PutUint16(b[6:8], (uint16(h.Flags)<<13)|h.FragOff)
	b[8] = h.TTL
	b[9] = h.Protocol
	binary.BigEndian.PutUint16(b[10:12], 0)
	copy(b[12:16], h.Src.To4())
	copy(b[16:20], h.Dst.To4())

	checksum := utils.CalculateChecksum(b)
	binary.BigEndian.PutUint16(b[10:12], checksum)

	return b, nil
}

type TCPHeader struct {
	SrcPort  uint16
	DstPort  uint16
	SeqNum   uint32
	AckNum   uint32
	DataOff  uint8
	Flags    uint8
	Window   uint16
	Checksum uint16
	Urgent   uint16
	Options  []byte
}

const (
	TCPFlagFIN = 0x01
	TCPFlagSYN = 0x02
	TCPFlagRST = 0x04
	TCPFlagPSH = 0x08
	TCPFlagACK = 0x10
	TCPFlagURG = 0x20
)

func (h *TCPHeader) Marshal(srcIP, dstIP net.IP) ([]byte, error) {
	headerLen := 20 + len(h.Options)
	b := make([]byte, headerLen)

	binary.BigEndian.PutUint16(b[0:2], h.SrcPort)
	binary.BigEndian.PutUint16(b[2:4], h.DstPort)
	binary.BigEndian.PutUint32(b[4:8], h.SeqNum)
	binary.BigEndian.PutUint32(b[8:12], h.AckNum)
	b[12] = h.DataOff << 4
	b[13] = h.Flags
	binary.BigEndian.PutUint16(b[14:16], h.Window)
	binary.BigEndian.PutUint16(b[16:18], 0)
	binary.BigEndian.PutUint16(b[18:20], h.Urgent)

	if len(h.Options) > 0 {
		copy(b[20:], h.Options)
	}

	pseudoHeader := buildPseudoHeader(srcIP, dstIP, syscall.IPPROTO_TCP, uint16(len(b)))
	checksumData := append(pseudoHeader, b...)
	checksum := utils.CalculateChecksum(checksumData)
	binary.BigEndian.PutUint16(b[16:18], checksum)

	return b, nil
}

type UDPHeader struct {
	SrcPort  uint16
	DstPort  uint16
	Length   uint16
	Checksum uint16
}

func (h *UDPHeader) Marshal(srcIP, dstIP net.IP, payload []byte) ([]byte, error) {
	h.Length = uint16(8 + len(payload))
	b := make([]byte, 8)

	binary.BigEndian.PutUint16(b[0:2], h.SrcPort)
	binary.BigEndian.PutUint16(b[2:4], h.DstPort)
	binary.BigEndian.PutUint16(b[4:6], h.Length)
	binary.BigEndian.PutUint16(b[6:8], 0)

	pseudoHeader := buildPseudoHeader(srcIP, dstIP, syscall.IPPROTO_UDP, h.Length)
	checksumData := append(pseudoHeader, b...)
	checksumData = append(checksumData, payload...)
	checksum := utils.CalculateChecksum(checksumData)
	binary.BigEndian.PutUint16(b[6:8], checksum)

	return append(b, payload...), nil
}

type ICMPHeader struct {
	Type     uint8
	Code     uint8
	Checksum uint16
	ID       uint16
	Seq      uint16
}

const (
	ICMPTypeEchoReply      = 0
	ICMPTypeEchoRequest    = 8
	ICMPTypeTimestamp      = 13
	ICMPTypeTimestampReply = 14
)

func (h *ICMPHeader) Marshal(payload []byte) ([]byte, error) {
	b := make([]byte, 8)
	b[0] = h.Type
	b[1] = h.Code
	binary.BigEndian.PutUint16(b[2:4], 0)
	binary.BigEndian.PutUint16(b[4:6], h.ID)
	binary.BigEndian.PutUint16(b[6:8], h.Seq)

	packet := append(b, payload...)
	checksum := utils.CalculateChecksum(packet)
	binary.BigEndian.PutUint16(packet[2:4], checksum)

	return packet, nil
}

func buildPseudoHeader(srcIP, dstIP net.IP, protocol uint8, length uint16) []byte {
	pseudo := make([]byte, 12)
	copy(pseudo[0:4], srcIP.To4())
	copy(pseudo[4:8], dstIP.To4())
	pseudo[8] = 0
	pseudo[9] = protocol
	binary.BigEndian.PutUint16(pseudo[10:12], length)
	return pseudo
}

// GetLocalIP returns the local IP address that would be used to reach the target
func GetLocalIP(target net.IP) (net.IP, error) {
	conn, err := net.Dial("udp", target.String()+":80")
	if err != nil {
		// Fallback to common interface
		return net.IPv4(127, 0, 0, 1), nil
	}
	defer conn.Close()

	localAddr := conn.LocalAddr().(*net.UDPAddr)
	return localAddr.IP, nil
}
