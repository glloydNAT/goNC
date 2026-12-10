package gonc

import "net"

const (
	telnetIAC  byte = 255
	telnetWILL byte = 251
	telnetWONT byte = 252
	telnetDO   byte = 253
	telnetDONT byte = 254
)

// buildTelnetResponses scans buf for Telnet IAC option negotiations and builds
// DONT/WONT replies matching netcat.c's atelnet().
func buildTelnetResponses(buf []byte) []byte {
	var resp []byte
	for i := 0; i < len(buf); i++ {
		if buf[i] != telnetIAC {
			continue
		}
		i++
		if i >= len(buf) {
			break
		}
		var reply byte
		switch buf[i] {
		case telnetWILL, telnetWONT:
			reply = telnetDONT
		case telnetDO, telnetDONT:
			reply = telnetWONT
		}
		if reply != 0 {
			i++
			if i >= len(buf) {
				break
			}
			resp = append(resp, telnetIAC, reply, buf[i])
		}
	}
	return resp
}

func (a *App) atelnet(conn net.Conn, buf []byte) {
	if resp := buildTelnetResponses(buf); len(resp) > 0 {
		_, _ = conn.Write(resp)
	}
}
