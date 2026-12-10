package gonc

import (
	"context"
	"errors"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"sync"
	"syscall"
	"time"

	"nat/gonc/internal/nc"
)

const wroteTxt = " sent %d, rcvd %d"

// Run executes the goNC CLI with the given argv slice and standard streams,
// returning the process exit code.
func Run(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	opts, positional, inSaved, err := ParseArgs(args, stdin, stderr)
	if err != nil {
		fmt.Fprintln(stderr, err.Error())
		return 1
	}

	if opts.CopySource {
		cwd, cwdErr := os.Getwd()
		if cwdErr != nil {
			fmt.Fprintf(stderr, "getting working directory: %v\n", cwdErr)
			return 1
		}
		copied, destPath, copyErr := nc.CopyArchive(cwd, stdin, stderr)
		if copyErr != nil {
			fmt.Fprintf(stderr, "copying source archive failed: %v\n", copyErr)
			return 1
		}
		if copied {
			fmt.Fprintf(stdout, "Copied %s to %s\n", nc.ArchiveName, destPath)
		}
		return 0
	}

	if opts.Help {
		PrintHelp(stdout)
		return 0
	}

	app := NewApp(opts, stdin, stdout, stderr)
	app.InSaved = inSaved

	if opts.Random {
		app.Rand = rand.New(rand.NewSource(time.Now().UnixNano()))
	}

	if opts.ExecProg != "" {
		app.Opts.HexFile = ""
	}
	if app.Opts.HexFile != "" {
		f, openErr := os.OpenFile(app.Opts.HexFile, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o664)
		if openErr != nil {
			_ = app.bail("can't open %s: %v", app.Opts.HexFile, openErr)
			return 1
		}
		app.HexOut = f
		defer f.Close()
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	sigCh := make(chan os.Signal, 2)
	signal.Notify(sigCh, syscall.SIGINT, syscall.SIGQUIT, syscall.SIGTERM)
	defer signal.Stop(sigCh)

	var active connHolder
	go func() {
		select {
		case <-sigCh:
			if app.Opts.Verbose > 1 {
				wNet, wOut := app.counts()
				app.holler(wroteTxt, wNet, wOut)
			}
			active.close()
			cancel()
		case <-ctx.Done():
		}
	}()

	code := app.execute(ctx, positional, &active)
	if ctx.Err() != nil {
		return 1
	}
	return code
}

type connHolder struct {
	mu   sync.Mutex
	conn net.Conn
}

func (h *connHolder) set(c net.Conn) {
	h.mu.Lock()
	h.conn = c
	h.mu.Unlock()
}

func (h *connHolder) close() {
	h.mu.Lock()
	c := h.conn
	h.conn = nil
	h.mu.Unlock()
	if c != nil {
		_ = c.Close()
	}
}

func (a *App) execute(ctx context.Context, positional []string, active *connHolder) int {
	var gates []*HostInfo
	for _, g := range a.Opts.Gates {
		gp, err := a.getHostPoop(g, a.Opts.Numeric, false)
		if err != nil {
			return 1
		}
		gates = append(gates, gp)
	}

	var lport uint16
	if a.Opts.LocalPortStr != "" {
		p := a.getPortPoop(a.Opts.LocalPortStr, 0)
		if p.Num == 0 {
			_ = a.bail("invalid local port %s", a.Opts.LocalPortStr)
			return 1
		}
		lport = p.Num
	}

	var ourAddr net.IP
	if a.Opts.LocalAddrStr != "" {
		wf, err := a.getHostPoop(a.Opts.LocalAddrStr, a.Opts.Numeric, a.Opts.Want6)
		if err != nil {
			return 1
		}
		if len(wf.Addrs) > 0 {
			ourAddr = wf.Addrs[0]
		}
	}

	var whereTo *HostInfo
	var themAddr net.IP
	posIdx := 0
	if posIdx < len(positional) {
		wt, err := a.getHostPoop(positional[posIdx], a.Opts.Numeric, a.Opts.Want6)
		if err != nil {
			return 1
		}
		whereTo = wt
		if len(wt.Addrs) > 0 {
			themAddr = wt.Addrs[0]
			posIdx++
		}
	}

	// Listen mode (-l).
	if a.Opts.Listen {
		var curPort uint16
		if posIdx < len(positional) {
			p := a.getPortPoop(positional[posIdx], 0)
			if p.Num == 0 {
				_ = a.bail("invalid port %s", positional[posIdx])
				return 1
			}
			curPort = p.Num
		}
		conn, err := a.doListen(ctx, themAddr, curPort, ourAddr, lport)
		if err != nil {
			var bErr *bailError
			if !errors.As(err, &bErr) {
				_ = a.bail("no connection: %v", err)
			}
			return 1
		}
		active.set(conn)
		if a.Opts.ExecProg != "" {
			if execErr := a.doExec(conn); execErr != nil {
				return 1
			}
			return 0
		}
		x := a.readwrite(conn)
		active.set(nil)
		if a.Opts.Verbose > 1 {
			wNet, wOut := a.counts()
			a.holler(wroteTxt, wNet, wOut)
		}
		return x
	}

	// Outbound connect / port scan mode.
	if whereTo == nil || themAddr == nil {
		_ = a.bail("no destination")
		return 1
	}
	portArgs := positional[posIdx:]
	if len(portArgs) == 0 {
		_ = a.bail("no port[s] to connect to")
		return 1
	}
	if len(portArgs) > 1 {
		a.Single = false
	}

	ourPort := lport
	lastExit := 0

	for _, spec := range portArgs {
		lo, hi, isRange, err := a.parsePortRange(spec)
		if err != nil {
			return 1
		}
		if isRange {
			a.Single = false
		}
		scanner := newPortScanner(lo, hi, a.Opts.Random, a.Rand)
		for {
			curPort, ok := scanner.next()
			if !ok {
				break
			}
			if ctx.Err() != nil {
				return 1
			}
			if lport == 0 && a.Opts.Random && a.Rand != nil {
				ourPort = uint16(a.Rand.Intn(65536-8192) + 8192)
			}

			portInfo := a.getPortPoop("", curPort)
			conn, connErr := a.doConnect(ctx, themAddr, curPort, ourAddr, ourPort, gates)
			if conn != nil && a.Opts.ZeroIO && a.Opts.UDPMode {
				if !a.udpTest(ctx, conn, themAddr) {
					conn = nil
					connErr = syscall.ECONNREFUSED
				}
			}

			if conn != nil {
				active.set(conn)
				lastExit = 0
				a.holler("%s [%s] %d (%s) open", whereTo.Name, whereTo.AddrStrs[0], curPort, portInfo.Name)
				if a.Opts.ExecProg != "" {
					if execErr := a.doExec(conn); execErr != nil {
						return 1
					}
				} else if !a.Opts.ZeroIO {
					lastExit = a.readwrite(conn)
				} else {
					_ = conn.Close()
				}
				active.set(nil)
			} else {
				lastExit = 1
				if a.Single || a.Opts.Verbose > 1 || !isConnRefused(connErr) {
					a.holler("%s [%s] %d (%s): %v", whereTo.Name, whereTo.AddrStrs[0], curPort, portInfo.Name, connErr)
				}
			}

			if a.Opts.Interval > 0 {
				time.Sleep(time.Duration(a.Opts.Interval) * time.Second)
			}
		}
	}

	if a.Opts.Verbose > 1 {
		wNet, wOut := a.counts()
		a.holler(wroteTxt, wNet, wOut)
	}
	if a.Single {
		return lastExit
	}
	return 0
}
