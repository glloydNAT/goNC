//go:build !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !linux

package gonc

import "fmt"

func applySocketOptions(_ uintptr, _ bool, _ bool, ipOpts []byte) (warn string, err error) {
	if len(ipOpts) > 0 {
		return "", fmt.Errorf("IP_OPTIONS unsupported on this platform")
	}
	return "", nil
}
