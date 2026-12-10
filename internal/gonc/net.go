package gonc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"sync"
	"syscall"
	"time"
)

const (
	ipOptLSRR = 0x83
	ipOptNOP  = 0x01
)

func (a *App) networkName() string {
	switch {
	case a.Opts.UDPMode && a.Opts.Want6:
		return "udp6"
	case a.Opts.UDPMode:
		return "udp4"
	case a.Opts.Want6:
		return "tcp6"
	default:
		return "tcp4"
	}
}

func buildLSRROptions(gates []*HostInfo, gatesPtr int, dst net.IP) []byte {
	dst4 := dst.To4()
	if dst4 == nil {
		return nil
	}
	opt := make([]byte, 0, ((len(gates)+1)*4)+4)
	opt = append(opt, ipOptLSRR)
	opt = append(opt, byte(((len(gates)+1)*4+3)&0xff))
	opt = append(opt, byte(gatesPtr))
	for _, g := range gates {
		if len(g.Addrs) > 0 {
			if g4 := g.Addrs[0].To4(); g4 != nil {
				opt = append(opt, g4...)
				continue
			}
		}
		opt = append(opt, 0, 0, 0, 0)
	}
	opt = append(opt, dst4...)
	opt = append(opt, ipOptNOP)
	return opt
}

func (a *App) makeControl(ipOpts []byte, errOut *error) func(network, address string, c syscall.RawConn) error {
	return func(network, address string, c syscall.RawConn) error {
		var sockErr error
		ctrlErr := c.Control(func(fd uintptr) {
			warn, err := applySocketOptions(fd, a.Opts.AllowBroad, true, ipOpts)
			if warn != "" {
				a.holler("%s", warn)
			}
			sockErr = err
		})
		if ctrlErr != nil {
			return ctrlErr
		}
		if sockErr != nil {
			if errOut != nil {
				*errOut = sockErr
			}
			return sockErr
		}
		return nil
	}
}

func isAddrInUse(err error) bool {
	return errors.Is(err, syscall.EADDRINUSE)
}

func isConnRefused(err error) bool {
	return errors.Is(err, syscall.ECONNREFUSED)
}

func formatAddrDisplay(ip net.IP) string {
	if ip == nil || ip.IsUnspecified() {
		return "any"
	}
	return ip.String()
}

func (a *App) doConnect(ctx context.Context, rad net.IP, rp uint16, lad net.IP, lp uint16, gates []*HostInfo) (net.Conn, error) {
	var ipOpts []byte
	if len(gates) > 0 {
		if a.Opts.Want6 {
			a.holler("Warning: source routing unavailable on this machine, ignoring")
		} else {
			ipOpts = buildLSRROptions(gates, a.Opts.GatesPtr, rad)
		}
	}

	var srcrtErr error
	dialer := &net.Dialer{
		Control: a.makeControl(ipOpts, &srcrtErr),
	}
	if a.Opts.Wait > 0 {
		dialer.Timeout = time.Duration(a.Opts.Wait) * time.Second
	}

	if lad != nil || lp != 0 {
		if a.Opts.UDPMode {
			dialer.LocalAddr = &net.UDPAddr{IP: lad, Port: int(lp)}
		} else {
			dialer.LocalAddr = &net.TCPAddr{IP: lad, Port: int(lp)}
		}
	}

	target := net.JoinHostPort(rad.String(), strconv.Itoa(int(rp)))
	network := a.networkName()

	attempts := 1
	if lad != nil || lp != 0 {
		attempts = 4
	}

	var conn net.Conn
	var err error
	for try := 0; try < attempts; try++ {
		conn, err = dialer.DialContext(ctx, network, target)
		if err == nil {
			return conn, nil
		}
		if srcrtErr != nil {
			return nil, a.bail("srcrt setsockopt fuxored: %v", srcrtErr)
		}
		if !isAddrInUse(err) || try == attempts-1 {
			break
		}
		a.holler("retrying local %s:%d", formatAddrDisplay(lad), lp)
		time.Sleep(2 * time.Second)
	}

	if isAddrInUse(err) && (lad != nil || lp != 0) {
		return nil, a.bail("Can't grab %s:%d with bind: %v", formatAddrDisplay(lad), lp, err)
	}
	return nil, err
}

func (a *App) doListen(ctx context.Context, rad net.IP, rp uint16, lad net.IP, lp uint16) (net.Conn, error) {
	if a.Opts.UDPMode && lp == 0 {
		return nil, a.bail("UDP listen needs -p arg")
	}

	lc := &net.ListenConfig{
		Control: a.makeControl(nil, nil),
	}
	bindIP := ""
	if lad != nil {
		bindIP = lad.String()
	} else if a.Opts.Want6 {
		bindIP = "::"
	} else {
		bindIP = "0.0.0.0"
	}
	localBind := net.JoinHostPort(bindIP, strconv.Itoa(int(lp)))
	network := a.networkName()

	attempts := 1
	if lad != nil || lp != 0 {
		attempts = 4
	}

	if a.Opts.UDPMode {
		var pc net.PacketConn
		var err error
		for try := 0; try < attempts; try++ {
			pc, err = lc.ListenPacket(ctx, network, localBind)
			if err == nil {
				break
			}
			if !isAddrInUse(err) || try == attempts-1 {
				return nil, a.bail("Can't grab %s:%d with bind: %v", formatAddrDisplay(lad), lp, err)
			}
			a.holler("retrying local %s:%d", formatAddrDisplay(lad), lp)
			time.Sleep(2 * time.Second)
		}

		if udpLocal, ok := pc.LocalAddr().(*net.UDPAddr); ok {
			a.holler("listening on [%s] %d ...", formatAddrDisplay(udpLocal.IP), udpLocal.Port)
		}

		if a.Opts.Wait > 0 {
			_ = pc.SetReadDeadline(time.Now().Add(time.Duration(a.Opts.Wait) * time.Second))
		}
		buf := make([]byte, bigSiz)
		n, remAddr, err := pc.ReadFrom(buf)
		if err != nil {
			pc.Close()
			return nil, err
		}
		_ = pc.SetReadDeadline(time.Time{})

		remUDP, ok := remAddr.(*net.UDPAddr)
		if !ok {
			pc.Close()
			return nil, fmt.Errorf("unexpected remote address %v", remAddr)
		}
		localIPStr := "0.0.0.0"
		if udpLocal, ok := pc.LocalAddr().(*net.UDPAddr); ok && udpLocal.IP != nil {
			localIPStr = udpLocal.IP.String()
		}
		if err := a.verifyPeer(localIPStr, remUDP.IP, uint16(remUDP.Port), rad, rp); err != nil {
			pc.Close()
			return nil, err
		}
		return newConnectedPacketConn(pc, remUDP, buf[:n]), nil
	}

	var ln net.Listener
	var err error
	for try := 0; try < attempts; try++ {
		ln, err = lc.Listen(ctx, network, localBind)
		if err == nil {
			break
		}
		if !isAddrInUse(err) || try == attempts-1 {
			return nil, a.bail("Can't grab %s:%d with bind: %v", formatAddrDisplay(lad), lp, err)
		}
		a.holler("retrying local %s:%d", formatAddrDisplay(lad), lp)
		time.Sleep(2 * time.Second)
	}

	if tcpLocal, ok := ln.Addr().(*net.TCPAddr); ok {
		a.holler("listening on [%s] %d ...", formatAddrDisplay(tcpLocal.IP), tcpLocal.Port)
	}

	if a.Opts.Wait > 0 {
		if tcpLn, ok := ln.(*net.TCPListener); ok {
			_ = tcpLn.SetDeadline(time.Now().Add(time.Duration(a.Opts.Wait) * time.Second))
		}
	}

	conn, err := ln.Accept()
	_ = ln.Close()
	if err != nil {
		return nil, err
	}

	remTCP, ok := conn.RemoteAddr().(*net.TCPAddr)
	if !ok {
		conn.Close()
		return nil, fmt.Errorf("unexpected remote address %v", conn.RemoteAddr())
	}
	localIPStr := "0.0.0.0"
	if tcpLocal, ok := conn.LocalAddr().(*net.TCPAddr); ok && tcpLocal.IP != nil {
		localIPStr = tcpLocal.IP.String()
	}
	if err := a.verifyPeer(localIPStr, remTCP.IP, uint16(remTCP.Port), rad, rp); err != nil {
		conn.Close()
		return nil, err
	}
	return conn, nil
}

func (a *App) verifyPeer(localIPStr string, remIP net.IP, remPort uint16, expectedIP net.IP, expectedPort uint16) error {
	whozis, err := a.getHostPoop(remIP.String(), a.Opts.Numeric, a.Opts.Want6)
	if err != nil {
		return err
	}
	rejected := false
	if expectedIP != nil && len(whozis.Addrs) > 0 && !expectedIP.Equal(whozis.Addrs[0]) {
		rejected = true
	}
	if expectedPort != 0 && remPort != expectedPort {
		rejected = true
	}
	if rejected {
		return a.bail("invalid connection to [%s] from %s [%s] %d",
			localIPStr, whozis.Name, whozis.AddrStrs[0], remPort)
	}
	a.holler("connect to [%s] from %s [%s] %d",
		localIPStr, whozis.Name, whozis.AddrStrs[0], remPort)
	return nil
}

func (a *App) udpTest(ctx context.Context, conn net.Conn, where net.IP) bool {
	probe := []byte{0}
	if n, err := conn.Write(probe); err != nil || n != 1 {
		a.holler("udptest first write failed?! %v", err)
	}
	if a.Opts.Wait > 0 {
		time.Sleep(time.Duration(a.Opts.Wait) * time.Second)
	} else {
		// TCP-ping trick against SLEAZE_PORT (31337) to wait one RTT for ICMP unreachable.
		tcpNet := "tcp4"
		if a.Opts.Want6 {
			tcpNet = "tcp6"
		}
		d := net.Dialer{Timeout: 5 * time.Second}
		if c, err := d.DialContext(ctx, tcpNet, net.JoinHostPort(where.String(), strconv.Itoa(sleazePort))); err == nil {
			_ = c.Close()
		}
	}
	if n, err := conn.Write(probe); err == nil && n == 1 {
		return true
	}
	_ = conn.Close()
	return false
}

// connectedPacketConn adapts a net.PacketConn locked to a single peer after
// receiving an initial datagram (preserving netcat.c's MSG_PEEK + connect behavior).
type connectedPacketConn struct {
	net.PacketConn
	remote   *net.UDPAddr
	mu       sync.Mutex
	firstPkt []byte
}

func newConnectedPacketConn(pc net.PacketConn, remote *net.UDPAddr, first []byte) *connectedPacketConn {
	return &connectedPacketConn{
		PacketConn: pc,
		remote:     remote,
		firstPkt:   append([]byte(nil), first...),
	}
}

func (c *connectedPacketConn) Read(p []byte) (int, error) {
	c.mu.Lock()
	if len(c.firstPkt) > 0 {
		n := copy(p, c.firstPkt)
		if n < len(c.firstPkt) {
			c.firstPkt = c.firstPkt[n:]
		} else {
			c.firstPkt = nil
		}
		c.mu.Unlock()
		return n, nil
	}
	c.mu.Unlock()

	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil {
			return n, err
		}
		udpAddr, ok := addr.(*net.UDPAddr)
		if ok && udpAddr.IP.Equal(c.remote.IP) && udpAddr.Port == c.remote.Port {
			return n, nil
		}
	}
}

func (c *connectedPacketConn) Write(p []byte) (int, error) {
	return c.PacketConn.WriteTo(p, c.remote)
}

func (c *connectedPacketConn) RemoteAddr() net.Addr {
	return c.remote
}

type writeCloser interface {
	CloseWrite() error
}

func closeWrite(conn net.Conn) {
	if wc, ok := conn.(writeCloser); ok {
		_ = wc.CloseWrite()
	}
}

var _ io.ReadWriteCloser = (*connectedPacketConn)(nil)
