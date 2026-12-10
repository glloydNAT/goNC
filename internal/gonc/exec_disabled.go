//go:build !GAPING_SECURITY_HOLE

package gonc

import (
	"fmt"
	"net"
)

// GapingSecurityHole controls whether -c and -e command execution flags are enabled.
const GapingSecurityHole = false

func (a *App) doExec(conn net.Conn) error {
	_ = conn.Close()
	return fmt.Errorf("GAPING_SECURITY_HOLE is disabled")
}
