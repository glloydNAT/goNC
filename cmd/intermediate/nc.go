package main

import (
	"os"

	"nat/gonc/internal/gonc"
)

func main() {
	os.Exit(gonc.Run(os.Args, os.Stdin, os.Stdout, os.Stderr))
}
