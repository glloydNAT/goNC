package gonc

import (
	"bytes"
	"fmt"
	"io"
	"strconv"
	"strings"
)

// ParseArgs parses netcat CLI flags (supporting bundled short flags, repeated -v,
// --copy-source, and interactive "Cmd line: " input when no args are supplied).
// It returns parsed options, remaining positional arguments, any leftover stdin
// bytes read after the "Cmd line: " newline, and an error if parsing fails.
func ParseArgs(args []string, stdin io.Reader, stderr io.Writer) (Options, []string, []byte, error) {
	opts := DefaultOptions()
	var inSaved []byte

	if len(args) <= 1 {
		fmt.Fprint(stderr, "Cmd line: ")
		buf := make([]byte, bigSiz-1)
		n, err := stdin.Read(buf)
		if n <= 0 || (err != nil && err != io.EOF) {
			return opts, nil, nil, fmt.Errorf("wrong")
		}
		data := buf[:n]
		lineEnd := n
		if idx := bytes.IndexByte(data, '\n'); idx >= 0 {
			lineEnd = idx + 1
			if lineEnd < n {
				inSaved = append([]byte(nil), data[lineEnd:]...)
			}
		}
		line := strings.TrimRight(string(data[:lineEnd]), "\r\n")
		tokens := splitSpaces(line)
		prog := "nc"
		if len(args) == 1 {
			prog = args[0]
		}
		args = append([]string{prog}, tokens...)
	}

	var positional []string
	rawArgs := args[1:]
	for i := 0; i < len(rawArgs); i++ {
		arg := rawArgs[i]
		if arg == "--" {
			positional = append(positional, rawArgs[i+1:]...)
			break
		}
		if strings.HasPrefix(arg, "--") {
			switch arg {
			case "--copy-source":
				opts.CopySource = true
			case "--help":
				opts.Help = true
			default:
				return opts, nil, nil, fmt.Errorf("nc -h for help")
			}
			continue
		}
		if !strings.HasPrefix(arg, "-") || arg == "-" {
			positional = append(positional, arg)
			continue
		}

		// Parse bundled short flags (e.g., -lvp 8080, -vv, -p8080).
		chars := arg[1:]
		for j := 0; j < len(chars); j++ {
			ch := chars[j]
			takeVal := func() (string, error) {
				if j+1 < len(chars) {
					val := chars[j+1:]
					j = len(chars) // consumed rest of cluster
					return val, nil
				}
				if i+1 >= len(rawArgs) {
					return "", fmt.Errorf("nc -h for help")
				}
				i++
				return rawArgs[i], nil
			}

			switch ch {
			case '4':
				opts.Want6 = false
			case '6':
				opts.Want6 = true
			case 'a':
				return opts, nil, nil, fmt.Errorf("all-A-records NIY")
			case 'b':
				opts.AllowBroad = true
			case 'c':
				if !GapingSecurityHole {
					return opts, nil, nil, fmt.Errorf("nc -h for help")
				}
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				opts.ExecProg = val
				opts.ExecUseSh = true
			case 'e':
				if !GapingSecurityHole {
					return opts, nil, nil, fmt.Errorf("nc -h for help")
				}
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				opts.ExecProg = val
				opts.ExecUseSh = false
			case 'd':
				opts.Debug = true
			case 'G':
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				x, convErr := strconv.Atoi(val)
				if convErr != nil || x == 0 || x != (x&0x1c) {
					return opts, nil, nil, fmt.Errorf("invalid hop pointer %d, must be multiple of 4 <= 28", x)
				}
				opts.GatesPtr = x
			case 'g':
				if len(opts.Gates) >= maxHops {
					return opts, nil, nil, fmt.Errorf("too many -g hops")
				}
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				opts.Gates = append(opts.Gates, val)
			case 'h':
				opts.Help = true
				return opts, positional, inSaved, nil
			case 'i':
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				x, convErr := strconv.Atoi(val)
				if convErr != nil || (x&0xffff) == 0 {
					return opts, nil, nil, fmt.Errorf("invalid interval time %s", val)
				}
				opts.Interval = x & 0xffff
			case 'l':
				opts.Listen = true
			case 'n':
				opts.Numeric = true
			case 'o':
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				opts.HexFile = val
			case 'p':
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				opts.LocalPortStr = val
			case 'q':
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				x, convErr := strconv.Atoi(val)
				if convErr != nil {
					return opts, nil, nil, fmt.Errorf("invalid quit delay %s", val)
				}
				opts.QuitDelay = x
			case 'r':
				opts.Random = true
			case 's':
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				opts.LocalAddrStr = val
			case 't':
				opts.Telnet = true
			case 'u':
				opts.UDPMode = true
			case 'v':
				opts.Verbose++
			case 'w':
				val, err := takeVal()
				if err != nil {
					return opts, nil, nil, err
				}
				x, convErr := strconv.Atoi(val)
				if convErr != nil || x <= 0 {
					return opts, nil, nil, fmt.Errorf("invalid wait-time %s", val)
				}
				opts.Wait = x
			case 'z':
				opts.ZeroIO = true
			default:
				return opts, nil, nil, fmt.Errorf("nc -h for help")
			}
		}
	}

	return opts, positional, inSaved, nil
}

// splitSpaces splits s on ASCII space characters, mirroring netcat.c's space-smashing
// behavior when reading arguments from stdin.
func splitSpaces(s string) []string {
	var out []string
	start := -1
	for i := 0; i < len(s); i++ {
		if s[i] == ' ' {
			if start >= 0 {
				out = append(out, s[start:i])
				start = -1
			}
		} else if start < 0 {
			start = i
		}
	}
	if start >= 0 {
		out = append(out, s[start:])
	}
	return out
}

// PrintHelp writes Hobbit's netcat usage banner (and --copy-source) to w.
func PrintHelp(w io.Writer) {
	fmt.Fprintln(w, "[v1.10]")
	fmt.Fprintln(w, "connect to somewhere:\tnc [-options] hostname port[s] [ports] ...")
	fmt.Fprintln(w, "listen for inbound:\tnc -l -p port [-options] [hostname] [port]")
	fmt.Fprintln(w, "options:")
	if GapingSecurityHole {
		fmt.Fprintln(w, "\t-c shell commands\tas `-e'; use /bin/sh to exec [dangerous!!]")
		fmt.Fprintln(w, "\t-e filename\t\tprogram to exec after connect [dangerous!!]")
	}
	fmt.Fprintln(w, "\t-4\t\t\tUse IPv4 (default)")
	fmt.Fprintln(w, "\t-6\t\t\tUse IPv6")
	fmt.Fprintln(w, "\t-b\t\t\tallow broadcasts")
	fmt.Fprintln(w, "\t-g gateway\t\tsource-routing hop point[s], up to 8")
	fmt.Fprintln(w, "\t-G num\t\t\tsource-routing pointer: 4, 8, 12, ...")
	fmt.Fprintln(w, "\t-h\t\t\tthis cruft")
	fmt.Fprintln(w, "\t-i secs\t\t\tdelay interval for lines sent, ports scanned")
	fmt.Fprintln(w, "\t-l\t\t\tlisten mode, for inbound connects")
	fmt.Fprintln(w, "\t-n\t\t\tnumeric-only IP addresses, no DNS")
	fmt.Fprintln(w, "\t-o file\t\t\thex dump of traffic")
	fmt.Fprintln(w, "\t-p port\t\t\tlocal port number")
	fmt.Fprintln(w, "\t-q secs\t\t\tquit after EOF on stdin and delay of secs")
	fmt.Fprintln(w, "\t-r\t\t\trandomize local and remote ports")
	fmt.Fprintln(w, "\t-s addr\t\t\tlocal source address")
	fmt.Fprintln(w, "\t-t\t\t\tanswer TELNET negotiation")
	fmt.Fprintln(w, "\t-u\t\t\tUDP mode")
	fmt.Fprintln(w, "\t-v\t\t\tverbose [use twice to be more verbose]")
	fmt.Fprintln(w, "\t-w secs\t\t\ttimeout for connects and final net reads")
	fmt.Fprintln(w, "\t-z\t\t\tzero-I/O mode [used for scanning]")
	fmt.Fprintln(w, "\t--copy-source\t\tcopy nc110.20180111.tar.xz to current directory")
	fmt.Fprintln(w, "port numbers can be individual or ranges: lo-hi [inclusive]")
}
