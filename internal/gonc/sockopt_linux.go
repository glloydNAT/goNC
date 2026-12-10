//go:build linux

package gonc

import (
	"syscall"
)

const linuxSoReusePort = 0x0f

func applySocketOptions(fd uintptr, allowBroad, reusePort bool, ipOpts []byte) (warn string, err error) {
	if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_REUSEADDR, 1); err != nil {
		warn = "nnetfd reuseaddr failed"
	}
	if allowBroad {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, syscall.SO_BROADCAST, 1); err != nil {
			warn = "nnetfd broadcast failed"
		}
	}
	if reusePort {
		if err := syscall.SetsockoptInt(int(fd), syscall.SOL_SOCKET, linuxSoReusePort, 1); err != nil {
			warn = "nnetfd reuseport failed"
		}
	}
	if len(ipOpts) > 0 {
		if err := syscall.SetsockoptString(int(fd), syscall.IPPROTO_IP, syscall.IP_OPTIONS, string(ipOpts)); err != nil {
			return warn, err
		}
	}
	return warn, nil
}
