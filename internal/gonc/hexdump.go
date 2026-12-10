package gonc

import (
	"fmt"
	"io"
)

const hexDigits = "0123456789abcdef"

// formatHexDump formats data into netcat.c oprint() lines starting at offset.
// which == 0 denotes outgoing ('>'), which != 0 denotes incoming ('<').
func formatHexDump(which int, data []byte, offset uint64) []byte {
	if len(data) == 0 {
		return nil
	}
	dir := byte('>')
	if which != 0 {
		dir = '<'
	}

	var out []byte
	pos := 0
	for pos < len(data) {
		chunkLen := 16
		if len(data)-pos < chunkLen {
			chunkLen = len(data) - pos
		}

		var line [78]byte
		for i := range line {
			line[i] = ' '
		}
		line[0] = dir
		line[1] = ' '
		hdr := fmt.Sprintf("%8.8x ", offset)
		copy(line[2:11], hdr)

		hexPos := 11
		ascPos := 61
		for i := 0; i < chunkLen; i++ {
			b := data[pos+i]
			line[hexPos] = hexDigits[b>>4]
			line[hexPos+1] = hexDigits[b&0x0f]
			line[hexPos+2] = ' '
			hexPos += 3
			if b > 31 && b < 127 {
				line[ascPos] = b
			} else {
				line[ascPos] = '.'
			}
			ascPos++
		}
		line[59] = '#'
		line[60] = ' '
		line[ascPos] = '\n'

		out = append(out, line[:ascPos+1]...)
		offset += uint64(chunkLen)
		pos += chunkLen
	}
	return out
}

func (a *App) oprint(which int, data []byte, offset uint64) error {
	if a.HexOut == nil || len(data) == 0 {
		return nil
	}
	formatted := formatHexDump(which, data, offset)
	a.mu.Lock()
	defer a.mu.Unlock()
	if _, err := a.HexOut.Write(formatted); err != nil && err != io.ErrClosedPipe {
		return a.bail("ofd write err: %v", err)
	}
	return nil
}
