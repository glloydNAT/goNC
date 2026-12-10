//go:build GAPING_SECURITY_HOLE

package gonc

import (
	"bytes"
	"fmt"
	"strings"
	"testing"
	"time"
)

func TestGapingSecurityHoleExec(t *testing.T) {
	port := reserveFreeTCPPort(t)
	var srvOut, srvErr bytes.Buffer
	srvDone := make(chan int, 1)

	go func() {
		srvDone <- Run([]string{"nc", "-n", "-l", "-p", fmt.Sprintf("%d", port), "-c", "printf 'hello-from-sh\\n'"}, strings.NewReader(""), &srvOut, &srvErr)
	}()

	time.Sleep(60 * time.Millisecond)

	var cliOut, cliErr bytes.Buffer
	cliCode := Run([]string{"nc", "-n", "127.0.0.1", fmt.Sprintf("%d", port)}, strings.NewReader(""), &cliOut, &cliErr)
	if cliCode != 0 {
		t.Fatalf("client exited %d, stderr: %s", cliCode, cliErr.String())
	}

	srvCode := <-srvDone
	if srvCode != 0 {
		t.Fatalf("server exited %d, stderr: %s", srvCode, srvErr.String())
	}
	if cliOut.String() != "hello-from-sh\n" {
		t.Fatalf("expected 'hello-from-sh\\n', got %q", cliOut.String())
	}
}
