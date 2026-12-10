//go:build GAPING_SECURITY_HOLE

package gonc

import (
	"io"
	"net"
	"os/exec"
	"path/filepath"
)

// GapingSecurityHole controls whether -c and -e command execution flags are enabled.
const GapingSecurityHole = true

func (a *App) doExec(conn net.Conn) error {
	var cmd *exec.Cmd
	if a.Opts.ExecUseSh {
		cmd = exec.Command("/bin/sh", "-c", a.Opts.ExecProg)
	} else {
		cmd = exec.Command(a.Opts.ExecProg)
		if len(cmd.Args) > 0 {
			cmd.Args[0] = filepath.Base(a.Opts.ExecProg)
		}
	}

	// Use StdinPipe rather than cmd.Stdin = conn so cmd.Wait() does not block
	// waiting for the remote peer to close the socket after the child exits.
	stdinPipe, err := cmd.StdinPipe()
	if err != nil {
		_ = conn.Close()
		return a.bail("exec %s failed: %v", a.Opts.ExecProg, err)
	}
	cmd.Stdout = conn
	cmd.Stderr = conn

	a.debugf("gonna exec %s...", a.Opts.ExecProg)
	if err := cmd.Start(); err != nil {
		_ = stdinPipe.Close()
		_ = conn.Close()
		return a.bail("exec %s failed: %v", a.Opts.ExecProg, err)
	}

	go func() {
		_, _ = io.Copy(stdinPipe, conn)
		_ = stdinPipe.Close()
	}()

	waitErr := cmd.Wait()
	_ = conn.Close()
	if waitErr != nil {
		return a.bail("exec %s failed: %v", a.Opts.ExecProg, waitErr)
	}
	return nil
}
