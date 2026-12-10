package gonc

import (
	"bytes"
	"fmt"
	"io"
	"math/rand"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"nat/gonc/internal/nc"
)

func TestParseArgsBundledAndStdinCmdLine(t *testing.T) {
	opts, pos, saved, err := ParseArgs([]string{"nc", "-lvvp8080", "-un", "--copy-source", "127.0.0.1", "9000"}, strings.NewReader(""), io.Discard)
	if err != nil {
		t.Fatalf("ParseArgs failed: %v", err)
	}
	if !opts.Listen || opts.Verbose != 2 || opts.LocalPortStr != "8080" || !opts.UDPMode || !opts.Numeric || !opts.CopySource {
		t.Fatalf("unexpected parsed opts: %+v", opts)
	}
	if len(pos) != 2 || pos[0] != "127.0.0.1" || pos[1] != "9000" {
		t.Fatalf("unexpected positional args: %v", pos)
	}
	if len(saved) != 0 {
		t.Fatalf("expected empty saved buffer, got %q", saved)
	}

	// Interactive stdin cmdline mode when len(args) == 1.
	var errBuf bytes.Buffer
	stdin := strings.NewReader("-vz 127.0.0.1 80\nhello-payload")
	opts, pos, saved, err = ParseArgs([]string{"nc"}, stdin, &errBuf)
	if err != nil {
		t.Fatalf("ParseArgs stdin mode failed: %v", err)
	}
	if !strings.Contains(errBuf.String(), "Cmd line: ") {
		t.Fatalf("expected Cmd line prompt, got %q", errBuf.String())
	}
	if opts.Verbose != 1 || !opts.ZeroIO || len(pos) != 2 || pos[0] != "127.0.0.1" || pos[1] != "80" {
		t.Fatalf("unexpected stdin parsed opts/pos: %+v %v", opts, pos)
	}
	if string(saved) != "hello-payload" {
		t.Fatalf("expected saved payload 'hello-payload', got %q", string(saved))
	}
}

func TestParseArgsValidation(t *testing.T) {
	cases := [][]string{
		{"nc", "-a"},
		{"nc", "-G", "5"},
		{"nc", "-i", "0"},
		{"nc", "-w", "0"},
		{"nc", "-g", "1", "-g", "2", "-g", "3", "-g", "4", "-g", "5", "-g", "6", "-g", "7", "-g", "8", "-g", "9"},
		{"nc", "--unknown-flag"},
	}
	for _, tc := range cases {
		if _, _, _, err := ParseArgs(tc, strings.NewReader(""), io.Discard); err == nil {
			t.Errorf("expected error for args %v, got nil", tc)
		}
	}
}

func TestPortRangeAndRandomScanner(t *testing.T) {
	app := NewApp(DefaultOptions(), strings.NewReader(""), io.Discard, io.Discard)
	lo, hi, isRange, err := app.parsePortRange("20-25")
	if err != nil {
		t.Fatalf("parsePortRange failed: %v", err)
	}
	if !isRange || lo != 20 || hi != 25 {
		t.Fatalf("got lo=%d hi=%d isRange=%v", lo, hi, isRange)
	}

	if got := unescape(`ftp\-data`); got != "ftp-data" {
		t.Fatalf("unescape failed: %q", got)
	}

	// Descending scan by default.
	s := newPortScanner(20, 22, false, nil)
	var seq []uint16
	for {
		p, ok := s.next()
		if !ok {
			break
		}
		seq = append(seq, p)
	}
	if fmt.Sprint(seq) != "[22 21 20]" {
		t.Fatalf("expected [22 21 20], got %v", seq)
	}

	// Randomized scan covers every port exactly once.
	rs := newPortScanner(100, 105, true, rand.New(rand.NewSource(42)))
	seen := map[uint16]bool{}
	for {
		p, ok := rs.next()
		if !ok {
			break
		}
		seen[p] = true
	}
	if len(seen) != 6 {
		t.Fatalf("expected 6 unique ports, got %v", seen)
	}
}

func TestFormatHexDumpAndTelnet(t *testing.T) {
	dump := string(formatHexDump(1, []byte("Hi!\n\x01"), 0x10))
	expected := "< 00000010 48 69 21 0a 01                                  # Hi!..\n"
	if dump != expected {
		t.Fatalf("hexdump mismatch:\ngot:  %q\nwant: %q", dump, expected)
	}

	in := []byte{
		telnetIAC, telnetWILL, 1,
		'A', 'B',
		telnetIAC, telnetDO, 24,
		telnetIAC, telnetWONT, 3,
		telnetIAC, telnetDONT, 5,
	}
	got := buildTelnetResponses(in)
	want := []byte{
		telnetIAC, telnetDONT, 1,
		telnetIAC, telnetWONT, 24,
		telnetIAC, telnetDONT, 3,
		telnetIAC, telnetWONT, 5,
	}
	if !bytes.Equal(got, want) {
		t.Fatalf("telnet responses mismatch: got %v, want %v", got, want)
	}
}

type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

func TestReadWritePipeAndTelnet(t *testing.T) {
	c1, c2 := net.Pipe()
	defer c1.Close()
	defer c2.Close()

	hexPath := filepath.Join(t.TempDir(), "pipe.hex")
	hexFile, err := os.OpenFile(hexPath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o664)
	if err != nil {
		t.Fatal(err)
	}
	defer hexFile.Close()

	opts := DefaultOptions()
	opts.Telnet = true
	opts.QuitDelay = -1
	var stdout, stderr syncBuffer
	app := NewApp(opts, strings.NewReader("client-msg\n"), &stdout, &stderr)
	app.HexOut = hexFile

	done := make(chan int, 1)
	go func() {
		done <- app.readwrite(c1)
	}()

	// Peer writes asynchronously (net.Pipe is synchronous/unbuffered) while reading replies.
	peerWriteDone := make(chan struct{})
	go func() {
		defer close(peerWriteDone)
		_, _ = c2.Write([]byte{telnetIAC, telnetWILL, 1})
		_, _ = c2.Write([]byte("server-msg\n"))
	}()

	buf := make([]byte, 128)
	var peerGot []byte
	_ = c2.SetReadDeadline(time.Now().Add(2 * time.Second))
	for len(peerGot) < 3+len("client-msg\n") {
		n, rErr := c2.Read(buf)
		if n > 0 {
			peerGot = append(peerGot, buf[:n]...)
		}
		if rErr != nil {
			break
		}
	}
	<-peerWriteDone
	_ = c2.Close()

	code := <-done
	if code != 0 {
		t.Fatalf("readwrite returned %d", code)
	}
	if !bytes.Contains(peerGot, []byte{telnetIAC, telnetDONT, 1}) {
		t.Fatalf("expected telnet DONT reply, got %v", peerGot)
	}
	if !bytes.Contains(peerGot, []byte("client-msg\n")) {
		t.Fatalf("expected client-msg on peer, got %q", string(peerGot))
	}
	if !strings.Contains(stdout.String(), "server-msg\n") {
		t.Fatalf("expected server-msg on stdout, got %q", stdout.String())
	}
	hexBytes, err := os.ReadFile(hexPath)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(hexBytes), "server-msg") || !strings.Contains(string(hexBytes), "client-msg") {
		t.Fatalf("expected both directions in hexdump, got:\n%s", string(hexBytes))
	}
}

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving free port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func TestTCPLoopbackTransferAndHexdump(t *testing.T) {
	port := reserveFreeTCPPort(t)
	hexPath := filepath.Join(t.TempDir(), "traffic.hex")

	srvInR, srvInW := io.Pipe()
	var srvOut, srvErr syncBuffer
	srvDone := make(chan int, 1)

	go func() {
		srvDone <- Run([]string{"nc", "-n", "-l", "-p", fmt.Sprintf("%d", port), "-v", "-o", hexPath}, srvInR, &srvOut, &srvErr)
	}()

	// Wait briefly until listener is bound.
	deadline := time.Now().Add(2 * time.Second)
	for {
		if strings.Contains(srvErr.String(), "listening on") || time.Now().After(deadline) {
			break
		}
		time.Sleep(15 * time.Millisecond)
	}

	cliErr := &bytes.Buffer{}
	cliOut := &bytes.Buffer{}
	cliCode := Run([]string{"nc", "-n", "-v", "-q", "0", "127.0.0.1", fmt.Sprintf("%d", port)}, strings.NewReader("ping-from-client\n"), cliOut, cliErr)
	if cliCode != 0 {
		t.Fatalf("client exited %d, stderr: %s", cliCode, cliErr.String())
	}

	_ = srvInW.Close()
	srvCode := <-srvDone
	if srvCode != 0 {
		t.Fatalf("server exited %d, stderr: %s", srvCode, srvErr.String())
	}
	if srvOut.String() != "ping-from-client\n" {
		t.Fatalf("server received %q, want %q", srvOut.String(), "ping-from-client\n")
	}

	hexBytes, err := os.ReadFile(hexPath)
	if err != nil {
		t.Fatalf("reading hexdump: %v", err)
	}
	if !strings.Contains(string(hexBytes), "ping-from-client") {
		t.Fatalf("expected payload in hexdump, got:\n%s", string(hexBytes))
	}
}

func TestUDPLoopbackTransfer(t *testing.T) {
	pc, err := net.ListenPacket("udp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserving UDP port: %v", err)
	}
	port := pc.LocalAddr().(*net.UDPAddr).Port
	_ = pc.Close()

	srvInR, srvInW := io.Pipe()
	var srvOut, srvErr syncBuffer
	srvDone := make(chan int, 1)

	go func() {
		srvDone <- Run([]string{"nc", "-u", "-n", "-l", "-p", fmt.Sprintf("%d", port), "-w", "1"}, srvInR, &srvOut, &srvErr)
	}()

	time.Sleep(50 * time.Millisecond)

	cliOut := &bytes.Buffer{}
	cliErr := &bytes.Buffer{}
	cliCode := Run([]string{"nc", "-u", "-n", "-q", "0", "127.0.0.1", fmt.Sprintf("%d", port)}, strings.NewReader("udp-hello\n"), cliOut, cliErr)
	if cliCode != 0 {
		t.Fatalf("UDP client exited %d, stderr: %s", cliCode, cliErr.String())
	}

	_ = srvInW.Close()
	<-srvDone
	if srvOut.String() != "udp-hello\n" {
		t.Fatalf("UDP server received %q, want %q", srvOut.String(), "udp-hello\n")
	}
}

func TestZeroIOConnectScan(t *testing.T) {
	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	defer ln.Close()
	port := ln.Addr().(*net.TCPAddr).Port

	go func() {
		c, aErr := ln.Accept()
		if aErr == nil {
			_ = c.Close()
		}
	}()

	var out, errBuf bytes.Buffer
	code := Run([]string{"nc", "-n", "-z", "-v", "127.0.0.1", fmt.Sprintf("%d", port)}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("expected scan exit 0, got %d (%s)", code, errBuf.String())
	}
	if !strings.Contains(errBuf.String(), "open") {
		t.Fatalf("expected open message in stderr, got %q", errBuf.String())
	}
}

func TestRunCopySourceInWorkingDir(t *testing.T) {
	origDir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = os.Chdir(origDir) }()

	var out, errBuf bytes.Buffer
	code := Run([]string{"nc", "--copy-source"}, strings.NewReader(""), &out, &errBuf)
	if code != 0 {
		t.Fatalf("Run --copy-source failed: code=%d stderr=%s", code, errBuf.String())
	}
	got, err := os.ReadFile(filepath.Join(tmpDir, nc.ArchiveName))
	if err != nil {
		t.Fatalf("reading copied archive: %v", err)
	}
	if !bytes.Equal(got, nc.Archive) {
		t.Fatal("copied archive differs from embedded archive")
	}
}
