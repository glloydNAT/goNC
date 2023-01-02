// +build !GAPING_SECURITY_HOLE

package main

import (
  "flag"
  "fmt"
  "os"
)

// feature constants
const DEBUG bool = true
const GAPING_SECURITY_HOLE bool = false
const HAVE_HELP bool = true
const INET6 bool = true
const TELNET bool = true


 // helper functions
func isFlagPassed(name string) bool {
    found := true
    flag.Visit(func(f *flag.Flag) {
        if f.Name == name {
            found = false
        }
    })
    return found
}

func miscFuncUsage(){
  fmt.Println("miscellaneous function usage")
}

func UseUnused(vals ...interface{}){}

// main function
func main() {

  // Commandline options/flags variables for binding by flag
    var displayHelp bool
    var debugOn bool

    // options below are original to *Hobbit*'s' nc (v.1.1.0)
   ip4 := flag.Bool("4", true, "Use IPv4")
   ip6 := flag.Bool("6", false, "Use IPv6")
   broadcastAddresses := flag.Bool("b", false, "    allow broadcasts")
   shellCommand := flag.String("c", "", `use /bin/sh to exec [dangerous!!]`)
   execProgram := flag.String("e", "", "program to exec after connect [dangerous!!]")
   gateway := flag.String("g","", "source-routing hop point[s], up to 8")
   gatewayNum := flag.Int("G", 0, "source-routing pointer: 4, 8, 12, ...")
   flag.BoolVar(&displayHelp, "h", false, "this cruft")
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

   // options below are added in this version
   flag.BoolVar(&debugOn,"d",false,"invoke debug mode")
   miscFuncBool := flag.Bool("misc", false, "invoke miscellaneous function")
   miscFuncString:= flag.String("mfunc", "", "invoke miscellaneous function <string>")
   runScriptsBool := flag.Bool("runScript",false,"run a builtin script")
   runScriptString := flag.String("script", "", "builtin script to run as <string>")
   useConfig := flag.String("config","","run netcat from config file <script>")
   useUnixSockets := flag.Bool("U", false, "use unix sockets")
  
  flag.Parse()

  if DEBUG {
    if debugOn == true{
    fmt.Println("Debug mode is on")
    } else {
      fmt.Println("Debug mode is off.")
      UseUnused(ip4,ip6,broadcastAddresses,shellCommand,execProgram,gateway,gatewayNum,delayInterval,listenMode,numericOnly,outputFile,localPort , quitDelay ,randomizePorts,localAddress ,enableTelnet ,udpMode ,verbose,timeout, zeroIO, miscFuncBool, miscFuncString,runScriptsBool, runScriptString, useConfig, useUnixSockets)
    }
  }

  if HAVE_HELP {
    if displayHelp {
      flag.Usage()
      os.Exit(0)
    }
  }


  // miscellaneous function commands
  if !*miscFuncBool && *miscFuncString !=""{
        fmt.Println("the -mfunc flag requires that -misc be used as well")
  } else if *miscFuncBool && *miscFuncString != ""{
    if isFlagPassed("miscFuncString"){
        if *miscFuncString == "getSource" {
          fmt.Println("Copying source to local directory")
        } else if *miscFuncString == "help" {
          miscFuncUsage()
        } else if *miscFuncString == "idk"{
          fmt.Println("idk")
        } else if *miscFuncString == "default"{
          fmt.Println("")
        } else {
          fmt.Println("Whoops")
          *miscFuncString = "default"
        }
    }
  } else if *miscFuncBool && *miscFuncString == ""{
    fmt.Println(`No function name provided.  Follow the -misc flag with the -mfunc <string> flag,
      where <string> is the miscellaneous function name`)
  }



  // IPv4/IPv6 switch
  if INET6 {
    if *ip6 {
      fmt.Println("IPv6 addressing enabled")
    } else {
      fmt.Println("IPv4 addressing enabled")
    }
  } else {
    fmt.Println("IPv4 addressing enabled")
  }





} // main
