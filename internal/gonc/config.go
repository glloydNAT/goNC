package gonc

import (
	"fmt"
	"io"
	"math/rand"
	"os"
	"sync"
)

const (
	bigSiz     = 8192
	sleazePort = 31337
	maxHops    = 8
)

// Options holds all parsed command-line flags for goNC.
type Options struct {
	Want6        bool
	AllowBroad   bool
	ExecProg     string
	ExecUseSh    bool
	Gates        []string
	GatesPtr     int
	Help         bool
	Interval     int
	Listen       bool
	Numeric      bool
	HexFile      string
	LocalPortStr string
	QuitDelay    int
	Random       bool
	LocalAddrStr string
	Telnet       bool
	UDPMode      bool
	Verbose      int
	Wait         int
	ZeroIO       bool
	CopySource   bool
	Debug        bool
}

// DefaultOptions returns Options initialized to netcat.c defaults.
func DefaultOptions() Options {
	return Options{
		GatesPtr:  4,
		QuitDelay: -1,
	}
}

// App encapsulates runtime state and I/O streams for a netcat invocation.
type App struct {
	Opts     Options
	Stdin    io.Reader
	Stdout   io.Writer
	Stderr   io.Writer
	HollerTo io.Writer

	Single  bool
	InSaved []byte

	mu       sync.Mutex
	WroteOut uint64
	WroteNet uint64
	HexOut   *os.File
	Rand     *rand.Rand
}

// NewApp constructs an App with the provided options and standard streams.
func NewApp(opts Options, stdin io.Reader, stdout, stderr io.Writer) *App {
	return &App{
		Opts:     opts,
		Stdin:    stdin,
		Stdout:   stdout,
		Stderr:   stderr,
		HollerTo: stderr,
		Single:   true,
	}
}

type bailError struct {
	code int
	msg  string
}

func (e *bailError) Error() string {
	return e.msg
}

func (a *App) holler(format string, args ...any) {
	if a.Opts.Verbose <= 0 {
		return
	}
	out := a.HollerTo
	if out == nil {
		out = a.Stderr
	}
	msg := fmt.Sprintf(format, args...)
	fmt.Fprintln(out, msg)
}

func (a *App) debugf(format string, args ...any) {
	if !a.Opts.Debug {
		return
	}
	fmt.Fprintf(a.Stdout, format+"\n", args...)
}

func (a *App) bail(format string, args ...any) error {
	a.Opts.Verbose = 1
	msg := fmt.Sprintf(format, args...)
	a.holler("%s", msg)
	return &bailError{code: 1, msg: msg}
}

func (a *App) addWroteOut(n int) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	prev := a.WroteOut
	a.WroteOut += uint64(n)
	return prev
}

func (a *App) addWroteNet(n int) uint64 {
	a.mu.Lock()
	defer a.mu.Unlock()
	prev := a.WroteNet
	a.WroteNet += uint64(n)
	return prev
}

func (a *App) counts() (netBytes, outBytes uint64) {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.WroteNet, a.WroteOut
}
