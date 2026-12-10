# goNC

A Go port of \*Hobbit\*'s **Netcat 1.10** (`cmd/intermediate/src/netcat.c`), with the original `nc110.20180111.tar.xz` source archive embedded directly in the compiled binary.

## Building

Requires Go 1.19+ (no external module dependencies).

Default build (`-c` and `-e` disabled):

```sh
go build -o gonc ./cmd/intermediate
```

Build with `GAPING_SECURITY_HOLE` enabled (`-c` and `-e` program execution):

```sh
go build -tags GAPING_SECURITY_HOLE -o gonc ./cmd/intermediate
```

## Usage

```text
connect to somewhere:   gonc [-options] hostname port[s] [ports] ...
listen for inbound:     gonc -l -p port [-options] [hostname] [port]
```

If invoked with no arguments, `gonc` prompts `Cmd line: ` on stderr and reads options and positional arguments from standard input (passing any bytes after the first newline as initial connection payload).

### Options

| Flag | Description |
| --- | --- |
| `-4` | Use IPv4 (default) |
| `-6` | Use IPv6 |
| `-b` | Allow broadcast addresses |
| `-c shell commands` | Execute via `/bin/sh -c` after connect *(requires `-tags GAPING_SECURITY_HOLE`)* |
| `-e filename` | Execute program after connect *(requires `-tags GAPING_SECURITY_HOLE`)* |
| `-g gateway` | Loose source-routing hop point(s), up to 8 |
| `-G num` | Source-routing pointer (`4`, `8`, `12`, ..., `28`) |
| `-h`, `--help` | Display usage help |
| `-i secs` | Delay interval for lines sent and ports scanned |
| `-l` | Listen mode for inbound connections |
| `-n` | Numeric-only IP addresses, no DNS lookups |
| `-o file` | Hex dump of traffic (`>` outbound, `<` inbound) |
| `-p port` | Local port number or service name |
| `-q secs` | Quit after EOF on stdin and delay of `secs` seconds |
| `-r` | Randomize local and remote ports |
| `-s addr` | Local source address |
| `-t` | Answer TELNET IAC option negotiation |
| `-u` | UDP mode |
| `-v` | Verbose (`-vv` for extra verbosity and byte counts) |
| `-w secs` | Timeout for connects, listens, and final net reads |
| `-z` | Zero-I/O mode (port scanning) |
| `--copy-source` | Copy the embedded `nc110.20180111.tar.xz` archive to the current working directory |

Port arguments may be single numbers, service names (escape hyphens as `ftp\-data`), or inclusive `lo-hi` ranges.

### Copying the Embedded Source Archive

The binary embeds `internal/nc/nc110.20180111.tar.xz`. To extract a copy into the directory from which you run `gonc`:

```sh
./gonc --copy-source
```

If `nc110.20180111.tar.xz` already exists in the current directory, `gonc` prints a warning and prompts `[y/N]` to overwrite or cancel.

## Testing

Run the full suite (including `-race`):

```sh
go test -race ./...
go test -tags GAPING_SECURITY_HOLE -race ./...
```

## License & Credits

Original Netcat 1.10 by \*Hobbit\* (`hobbit@avian.org`), freely given to the Internet community with no restrictions except giving credit where it is due and no responsibility assumed. See [LICENSE](LICENSE) for full details.
