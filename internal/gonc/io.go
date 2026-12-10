package gonc

import (
	"bytes"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"
)

// findLine returns the inclusive byte length up to the first '\n' in buf,
// or len(buf) if no newline is present (matching netcat.c's findline).
func findLine(buf []byte) int {
	if len(buf) == 0 || len(buf) > bigSiz {
		return 0
	}
	if idx := bytes.IndexByte(buf, '\n'); idx >= 0 {
		return idx + 1
	}
	return len(buf)
}

func (a *App) readwrite(conn net.Conn) int {
	defer conn.Close()

	var stdinClosed atomic.Bool
	stdinAlreadyConsumed := false

	var preload []byte
	if len(a.InSaved) > 0 {
		preload = append([]byte(nil), a.InSaved...)
		if a.Single {
			a.InSaved = nil
		} else {
			stdinAlreadyConsumed = true
			stdinClosed.Store(true)
		}
	}

	if a.Opts.Interval > 0 {
		time.Sleep(time.Duration(a.Opts.Interval) * time.Second)
	}

	doneCh := make(chan int, 2)
	var quitTimer *time.Timer
	defer func() {
		if quitTimer != nil {
			quitTimer.Stop()
		}
	}()

	// Network -> Stdout loop.
	go func() {
		buf := make([]byte, bigSiz)
		netRetry := 2
		for {
			if a.Opts.Wait > 0 {
				_ = conn.SetReadDeadline(time.Now().Add(time.Duration(a.Opts.Wait) * time.Second))
			}
			n, err := conn.Read(buf)
			if n > 0 {
				netRetry = 2
				chunk := buf[:n]
				if a.Opts.Telnet {
					a.atelnet(conn, chunk)
				}
				if _, wErr := a.Stdout.Write(chunk); wErr != nil {
					doneCh <- 1
					return
				}
				prev := a.addWroteOut(n)
				if a.HexOut != nil {
					_ = a.oprint(1, chunk, prev)
				}
				a.debugf("wrote %d to stdout", n)
			}
			if err != nil {
				var netErr net.Error
				if a.Opts.Wait > 0 && errors.As(err, &netErr) && netErr.Timeout() {
					if stdinClosed.Load() {
						netRetry--
						if netRetry <= 0 {
							if a.Opts.Verbose > 1 {
								a.holler("net timeout")
							}
							doneCh <- 0
							return
						}
					}
					continue
				}
				doneCh <- 0
				return
			}
		}
	}()

	// Stdin -> Network loop.
	sendChunk := func(data []byte) bool {
		pos := 0
		for pos < len(data) {
			sendLen := len(data) - pos
			if a.Opts.Interval > 0 {
				sendLen = findLine(data[pos:])
			}
			written := 0
			for written < sendLen {
				w, err := conn.Write(data[pos+written : pos+sendLen])
				if w > 0 {
					prev := a.addWroteNet(w)
					if a.HexOut != nil {
						_ = a.oprint(0, data[pos+written:pos+written+w], prev)
					}
					a.debugf("wrote %d to net", w)
					written += w
				}
				if err != nil {
					return false
				}
			}
			pos += sendLen
			if a.Opts.Interval > 0 {
				time.Sleep(time.Duration(a.Opts.Interval) * time.Second)
			}
		}
		return true
	}

	go func() {
		if len(preload) > 0 {
			if !sendChunk(preload) {
				return
			}
		}
		if stdinAlreadyConsumed || a.Stdin == nil {
			stdinClosed.Store(true)
			return
		}

		buf := make([]byte, bigSiz)
		for {
			n, err := a.Stdin.Read(buf)
			if n > 0 {
				chunk := buf[:n]
				if !a.Single {
					a.InSaved = append([]byte(nil), chunk...)
				}
				if !sendChunk(chunk) {
					return
				}
				if !a.Single {
					stdinClosed.Store(true)
					return
				}
			}
			if err != nil {
				stdinClosed.Store(true)
				if err == io.EOF || n == 0 {
					if a.Opts.QuitDelay == 0 {
						closeWrite(conn)
						_ = conn.Close()
						doneCh <- 0
					} else if a.Opts.QuitDelay > 0 {
						closeWrite(conn)
						quitTimer = time.AfterFunc(time.Duration(a.Opts.QuitDelay)*time.Second, func() {
							_ = conn.Close()
							doneCh <- 0
						})
					}
				}
				return
			}
		}
	}()

	return <-doneCh
}
