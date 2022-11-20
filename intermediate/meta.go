package main

import (
  "flag"

)

func UseUnused(vals ...interface{}) {}

func main() {






   ip4 := flag.Bool("4", true, "Use IPv4 (default)")
   ip6 := flag.Bool("6", false, "Use IPv6")
   broadcastAddresses := flag.Bool("b", false, "    allow broadcasts")
   shellCommand := flag.String("c", "", `use /bin/sh to exec [dangerous!!]`)
   execProgram := flag.String("e", "", "program to exec after connect [dangerous!!]")
   gateway := flag.String("g","", "source-routing hop point[s], up to 8")
   gatewayNum := flag.Int("G", 0, "source-routing pointer: 4, 8, 12, ...")
   displayHelp := flag.Bool("h", false, "this cruft")
   delayInterval := flag.Int("i", 0, "delay interval for lines sent, ports scanned")
   listenMode := flag.Bool("l", false, "listen mode, for inbound connects")
   numericOnly := flag.Bool("n", false, "numeric-only IP addresses, no DNS")
   outputFile := flag.String("o", "", "hex dump of traffic")
   localPort := flag.Int("p", 0, "local port number")
   quitDelay := flag.Int("q", 0, "quit after EOF on stdin and delay of secs")
   randomizePorts := flag.Bool("r", false, "randomize local and remote ports")
   localAddress := flag.String("s", "", "local source address")
   enableTelnet := flag.Bool("t", false, "answer TELNET negotiation")
   udpMode := flag.Bool("u", false, "UDP mode")
   verbose := flag.Bool("v", false, "verbose [use twice to be more verbose]")
   timeout := flag.Int("w", 0, "timeout for connects and final net reads")
   zeroIO := flag.Bool("z",false, "zero-I/O mode [used for scanning]")

  flag.Parse()
  flag.Usage()


UseUnused(ip4,ip6,broadcastAddresses,shellCommand,execProgram,gateway,gatewayNum,displayHelp,delayInterval,listenMode,numericOnly,outputFile,localPort , quitDelay ,randomizePorts, localAddress ,enableTelnet ,udpMode ,verbose,timeout, zeroIO )

}
