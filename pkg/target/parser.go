package target

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"strconv"
	"strings"

	"github.com/scanvoy/scanvoy/pkg/utils"
)

type Target struct {
	IP       net.IP
	Hostname string
}

func ParseTargets(targetSpecs []string, excludeSpecs []string, resolveDNS bool) ([]Target, error) {
	var targets []Target
	seen := make(map[string]bool)

	for _, spec := range targetSpecs {
		parsed, err := parseTargetSpec(spec, resolveDNS)
		if err != nil {
			return nil, err
		}
		for _, t := range parsed {
			key := t.IP.String()
			if !seen[key] {
				targets = append(targets, t)
				seen[key] = true
			}
		}
	}

	if len(excludeSpecs) > 0 {
		targets = excludeTargets(targets, excludeSpecs, resolveDNS)
	}

	return targets, nil
}

func parseTargetSpec(spec string, resolveDNS bool) ([]Target, error) {
	spec = strings.TrimSpace(spec)

	if strings.Contains(spec, "/") {
		return parseCIDR(spec)
	}

	if strings.Contains(spec, "-") && !strings.Contains(spec, ":") {
		return parseIPRange(spec)
	}

	if ip := net.ParseIP(spec); ip != nil {
		return []Target{{IP: ip, Hostname: spec}}, nil
	}

	if resolveDNS {
		ips, err := utils.ResolveHost(spec)
		if err != nil {
			return nil, utils.NewHostResolutionError(spec, err)
		}
		var targets []Target
		for _, ip := range ips {
			targets = append(targets, Target{IP: ip, Hostname: spec})
		}
		return targets, nil
	}

	return nil, utils.NewInvalidArgumentError(fmt.Sprintf("invalid target specification: %s", spec))
}

func parseCIDR(cidr string) ([]Target, error) {
	_, ipnet, err := net.ParseCIDR(cidr)
	if err != nil {
		return nil, utils.NewInvalidArgumentError(fmt.Sprintf("invalid CIDR notation: %s", cidr))
	}

	var targets []Target
	for ip := ipnet.IP.Mask(ipnet.Mask); ipnet.Contains(ip); inc(ip) {
		ipCopy := make(net.IP, len(ip))
		copy(ipCopy, ip)
		targets = append(targets, Target{IP: ipCopy})
	}

	if len(targets) > 2 {
		targets = targets[1 : len(targets)-1]
	}

	return targets, nil
}

func parseIPRange(rangeSpec string) ([]Target, error) {
	parts := strings.Split(rangeSpec, ".")
	if len(parts) != 4 {
		return nil, utils.NewInvalidArgumentError(fmt.Sprintf("invalid IP range: %s", rangeSpec))
	}

	var targets []Target

	octets := make([][]int, 4)
	for i, part := range parts {
		if strings.Contains(part, "-") {
			rangeParts := strings.Split(part, "-")
			if len(rangeParts) != 2 {
				return nil, utils.NewInvalidArgumentError(fmt.Sprintf("invalid octet range: %s", part))
			}
			start, err := strconv.Atoi(rangeParts[0])
			if err != nil || start < 0 || start > 255 {
				return nil, utils.NewInvalidArgumentError(fmt.Sprintf("invalid start value: %s", rangeParts[0]))
			}
			end, err := strconv.Atoi(rangeParts[1])
			if err != nil || end < 0 || end > 255 {
				return nil, utils.NewInvalidArgumentError(fmt.Sprintf("invalid end value: %s", rangeParts[1]))
			}
			for j := start; j <= end; j++ {
				octets[i] = append(octets[i], j)
			}
		} else {
			val, err := strconv.Atoi(part)
			if err != nil || val < 0 || val > 255 {
				return nil, utils.NewInvalidArgumentError(fmt.Sprintf("invalid octet: %s", part))
			}
			octets[i] = []int{val}
		}
	}

	for _, o1 := range octets[0] {
		for _, o2 := range octets[1] {
			for _, o3 := range octets[2] {
				for _, o4 := range octets[3] {
					ip := net.IPv4(byte(o1), byte(o2), byte(o3), byte(o4))
					targets = append(targets, Target{IP: ip})
				}
			}
		}
	}

	return targets, nil
}

func ParseTargetsFromFile(filename string, resolveDNS bool) ([]Target, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, utils.NewFileOutputError(filename, err)
	}
	defer file.Close()

	var targetSpecs []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			targetSpecs = append(targetSpecs, line)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, utils.NewFileOutputError(filename, err)
	}

	return ParseTargets(targetSpecs, nil, resolveDNS)
}

func ParseExcludeFromFile(filename string) ([]string, error) {
	file, err := os.Open(filename)
	if err != nil {
		return nil, utils.NewFileOutputError(filename, err)
	}
	defer file.Close()

	var excludeSpecs []string
	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line != "" && !strings.HasPrefix(line, "#") {
			excludeSpecs = append(excludeSpecs, line)
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, utils.NewFileOutputError(filename, err)
	}

	return excludeSpecs, nil
}

func excludeTargets(targets []Target, excludeSpecs []string, resolveDNS bool) []Target {
	excludeMap := make(map[string]bool)

	for _, spec := range excludeSpecs {
		excluded, err := parseTargetSpec(spec, resolveDNS)
		if err != nil {
			continue
		}
		for _, t := range excluded {
			excludeMap[t.IP.String()] = true
		}
	}

	var filtered []Target
	for _, t := range targets {
		if !excludeMap[t.IP.String()] {
			filtered = append(filtered, t)
		}
	}

	return filtered
}

func inc(ip net.IP) {
	for j := len(ip) - 1; j >= 0; j-- {
		ip[j]++
		if ip[j] > 0 {
			break
		}
	}
}
