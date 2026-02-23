package main

import (
	"fmt"
	"log"

	"github.com/cocotyty/sshconf"
)

func main() {
	// Example 1: Parse SSH config from string
	configStr := `
# Global defaults
Host *
    User defaultuser
    Port 22
    IdentityFile ~/.ssh/id_rsa

# Work servers
Host *.work.example.com
    User workuser
    Port 2222
    IdentityFile ~/.ssh/work_key
    ForwardAgent yes

# Specific production server
Host prod.work.example.com
    Hostname 10.0.1.100
    User prodadmin

# Jump host configuration
Host jump
    Hostname jump.example.com
    User jumpuser
    Port 2222

Host *.internal
    ProxyCommand ssh -W %h:%p jump
    User internaluser
`

	config, err := sshconf.ParseString(configStr)
	if err != nil {
		log.Fatalf("Failed to parse config: %v", err)
	}

	// Example 2: Query configuration for different hosts
	hosts := []string{
		"random-host",
		"web.work.example.com",
		"prod.work.example.com",
		"server.internal",
	}

	fmt.Println("=== SSH Config Lookup ===")
	for _, host := range hosts {
		opts := config.GetConfigForHost(host)
		fmt.Printf("\nHost: %s\n", host)
		fmt.Printf("  User: %s\n", opts.User)
		fmt.Printf("  Port: %d\n", opts.Port)
		fmt.Printf("  Hostname: %s\n", opts.Hostname)
		if len(opts.IdentityFile) > 0 {
			fmt.Printf("  IdentityFile: %v\n", opts.IdentityFile)
		}
		if opts.ForwardAgent != "" {
			fmt.Printf("  ForwardAgent: %s\n", opts.ForwardAgent)
		}
		if opts.ProxyCommand != "" {
			fmt.Printf("  ProxyCommand: %s\n", opts.ProxyCommand)
		}
	}

	// Example 3: Iterate over all host blocks
	fmt.Println("\n=== All Host Blocks ===")
	for _, host := range config.Hosts {
		fmt.Printf("\nPattern: %s\n", host.Pattern)
		fmt.Printf("  User: %s\n", host.Config.User)
		fmt.Printf("  Port: %d\n", host.Config.Port)
	}

	// Example 4: Expand tokens in paths
	fmt.Println("\n=== Token Expansion ===")
	fmt.Printf("Tokens like %%h (hostname), %%p (port), %%r (remote user), %%u (local user)\n")
	fmt.Printf("can be used in configuration values like ControlPath:\n")
	fmt.Printf("  ControlPath ~/.ssh/sockets/%%h-%%p-%%r\n")
	fmt.Printf("would expand to a unique path based on connection parameters\n")
}
