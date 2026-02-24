package main

import (
	"fmt"
	"github.com/cocotyty/sshconf"
	"os"
)

func main() {
	if len(os.Args) < 2 {
		fmt.Println("Usage: test-global <config-file>")
		os.Exit(1)
	}

	cfg, err := sshconf.ParseFile(os.Args[1])
	if err != nil {
		fmt.Printf("Error: %v\n", err)
		os.Exit(1)
	}

	fmt.Println("=== Global Options ===")
	fmt.Printf("AddKeysToAgent: %s\n", cfg.GlobalOptions.AddKeysToAgent)
	fmt.Printf("ForwardAgent: %s\n", cfg.GlobalOptions.ForwardAgent)

	fmt.Println("\n=== Hosts ===")
	for _, host := range cfg.Hosts {
		fmt.Printf("Pattern: %s\n", host.Pattern)
		if host.Config.User != "" {
			fmt.Printf("  User: %s\n", host.Config.User)
		}
		if host.Config.Hostname != "" {
			fmt.Printf("  Hostname: %s\n", host.Config.Hostname)
		}
	}
}
