package gonc

import (
	"bufio"
	"context"
	"fmt"
	"math/rand"
	"net"
	"net/netip"
	"os"
	"strconv"
	"strings"
	"sync"
	"time"
)

const unknownHost = "(UNKNOWN)"

// HostInfo holds resolved host metadata analogous to netcat.c's host_poop/host6_poop.
type HostInfo struct {
	Name     string
	Addrs    []net.IP
	AddrStrs []string
}

// PortInfo holds resolved port metadata analogous to netcat.c's port_poop.
type PortInfo struct {
	Name string
	Num  uint16
}

func (a *App) compareHosts(info *HostInfo, revName string) bool {
	if !strings.EqualFold(info.Name, revName) {
		a.holler("DNS fwd/rev mismatch: %s != %s", info.Name, revName)
		return true
	}
	return false
}

func lookupIPFamily(name string, want6 bool) ([]net.IP, error) {
	network := "ip4"
	if want6 {
		network = "ip6"
	}
	addrs, err := net.DefaultResolver.LookupNetIP(context.Background(), network, name)
	if err != nil {
		return nil, err
	}
	var out []net.IP
	for _, addr := range addrs {
		if want6 {
			out = append(out, net.IP(addr.AsSlice()))
		} else {
			v4 := addr.As4()
			out = append(out, net.IP(v4[:]))
		}
		if len(out) >= 8 {
			break
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("no addresses found for %s", name)
	}
	return out, nil
}

func (a *App) getHostPoop(name string, numeric, want6 bool) (*HostInfo, error) {
	if name == "" {
		return nil, a.bail("gethostpoop fuxored")
	}
	info := &HostInfo{Name: unknownHost}

	parsed, parseErr := netip.ParseAddr(name)
	isMatchingNumeric := parseErr == nil && ((want6 && parsed.Is6()) || (!want6 && parsed.Is4()))

	if !isMatchingNumeric {
		if numeric {
			return nil, a.bail("Can't parse %s as an IP address", name)
		}
		ips, err := lookupIPFamily(name, want6)
		if err != nil {
			return nil, a.bail("%s: forward host lookup failed: %v", name, err)
		}
		if cname, cErr := net.LookupCNAME(name); cErr == nil && cname != "" {
			info.Name = strings.TrimSuffix(cname, ".")
		} else {
			info.Name = name
		}
		for _, ip := range ips {
			info.Addrs = append(info.Addrs, ip)
			info.AddrStrs = append(info.AddrStrs, ip.String())
		}
		if a.Opts.Verbose == 0 {
			return info, nil
		}
		for _, addrStr := range info.AddrStrs {
			revNames, rErr := net.LookupAddr(addrStr)
			if rErr != nil || len(revNames) == 0 {
				a.holler("Warning: inverse host lookup failed for %s: %v", addrStr, rErr)
			} else {
				a.compareHosts(info, strings.TrimSuffix(revNames[0], "."))
			}
		}
		return info, nil
	}

	// Numeric IP branch.
	ip := net.IP(parsed.AsSlice())
	info.Addrs = []net.IP{ip}
	info.AddrStrs = []string{parsed.String()}
	if numeric || a.Opts.Verbose == 0 {
		return info, nil
	}

	revNames, rErr := net.LookupAddr(parsed.String())
	if rErr != nil || len(revNames) == 0 {
		a.holler("%s: inverse host lookup failed: %v", name, rErr)
		return info, nil
	}
	info.Name = strings.TrimSuffix(revNames[0], ".")
	fwdIPs, fErr := lookupIPFamily(info.Name, want6)
	if fErr != nil || len(fwdIPs) == 0 {
		a.holler("Warning: forward host lookup failed for %s: %v", info.Name, fErr)
		return info, nil
	}
	if cname, cErr := net.LookupCNAME(info.Name); cErr == nil && cname != "" {
		a.compareHosts(info, strings.TrimSuffix(cname, "."))
	}
	return info, nil
}

var (
	servicesOnce sync.Once
	servicesMap  map[string]string // "port/proto" -> service name
)

func loadServices() map[string]string {
	servicesOnce.Do(func() {
		servicesMap = make(map[string]string)
		f, err := os.Open("/etc/services")
		if err != nil {
			return
		}
		defer f.Close()
		scanner := bufio.NewScanner(f)
		for scanner.Scan() {
			line := scanner.Text()
			if idx := strings.IndexByte(line, '#'); idx >= 0 {
				line = line[:idx]
			}
			fields := strings.Fields(line)
			if len(fields) < 2 {
				continue
			}
			key := strings.ToLower(fields[1])
			if _, exists := servicesMap[key]; !exists {
				servicesMap[key] = fields[0]
			}
		}
	})
	return servicesMap
}

func lookupServiceByPort(port uint16, proto string) string {
	m := loadServices()
	return m[fmt.Sprintf("%d/%s", port, proto)]
}

func (a *App) getPortPoop(pstring string, pnum uint16) PortInfo {
	proto := "tcp"
	if a.Opts.UDPMode {
		proto = "udp"
	}
	info := PortInfo{Name: "?"}

	if pnum != 0 {
		if pstring != "" {
			return info
		}
		if sname := lookupServiceByPort(pnum, proto); sname != "" {
			info.Name = sname
		}
		info.Num = pnum
		return info
	}

	if pstring != "" {
		if x, err := strconv.Atoi(pstring); err == nil {
			if x > 0 && x <= 65535 {
				return a.getPortPoop("", uint16(x))
			}
			return info
		}
		if a.Opts.Numeric {
			return info
		}
		portNum, err := net.LookupPort(proto, pstring)
		if err == nil && portNum > 0 && portNum <= 65535 {
			if sname := lookupServiceByPort(uint16(portNum), proto); sname != "" {
				info.Name = sname
			} else {
				info.Name = pstring
			}
			info.Num = uint16(portNum)
			return info
		}
	}
	return info
}

// unescape translates `\-` into `-`, matching netcat.c's unescape().
func unescape(s string) string {
	return strings.ReplaceAll(s, `\-`, "-")
}

// parsePortRange parses a port or inclusive lo-hi range (respecting escaped `\-`).
func (a *App) parsePortRange(spec string) (lo, hi uint16, isRange bool, err error) {
	dashIdx := -1
	for i := 0; i < len(spec); i++ {
		if spec[i] == '-' && (i == 0 || spec[i-1] != '\\') {
			dashIdx = i
			break
		}
	}

	if dashIdx >= 0 {
		loPart := unescape(spec[:dashIdx])
		hiPart := unescape(spec[dashIdx+1:])
		hiInfo := a.getPortPoop(hiPart, 0)
		if hiInfo.Num == 0 {
			return 0, 0, false, a.bail("invalid port %s", hiPart)
		}
		loInfo := a.getPortPoop(loPart, 0)
		if loInfo.Num == 0 {
			return 0, 0, false, a.bail("invalid port %s", spec)
		}
		if hiInfo.Num > loInfo.Num {
			return loInfo.Num, hiInfo.Num, true, nil
		}
		return loInfo.Num, loInfo.Num, false, nil
	}

	clean := unescape(spec)
	loInfo := a.getPortPoop(clean, 0)
	if loInfo.Num == 0 {
		return 0, 0, false, a.bail("invalid port %s", spec)
	}
	return loInfo.Num, loInfo.Num, false, nil
}

// portScanner iterates over [lo, hi] descending or in randomized order when -r is set.
type portScanner struct {
	ports []uint16
	idx   int
}

func newPortScanner(lo, hi uint16, random bool, rng *rand.Rand) *portScanner {
	count := int(hi) - int(lo) + 1
	ports := make([]uint16, count)
	if random {
		for i := 0; i < count; i++ {
			ports[i] = lo + uint16(i)
		}
		if rng == nil {
			rng = rand.New(rand.NewSource(time.Now().UnixNano()))
		}
		rng.Shuffle(len(ports), func(i, j int) {
			ports[i], ports[j] = ports[j], ports[i]
		})
	} else {
		// netcat.c scans ranges from hi down to lo.
		for i := 0; i < count; i++ {
			ports[i] = hi - uint16(i)
		}
	}
	return &portScanner{ports: ports}
}

func (s *portScanner) next() (uint16, bool) {
	if s.idx >= len(s.ports) {
		return 0, false
	}
	p := s.ports[s.idx]
	s.idx++
	return p, true
}
