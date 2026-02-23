package sshconf

import (
	"strings"
	"testing"
)

func TestParse_MatchKeyword(t *testing.T) {
	// Match keyword should be supported similar to Host
	input := `
Match host *.example.com user admin
    Port 2222
    User root
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	// Match blocks are treated as Host blocks for now
	if len(config.Hosts) != 1 {
		t.Fatalf("Expected 1 host/match block, got %d", len(config.Hosts))
	}
}

func TestParse_CaseInsensitive(t *testing.T) {
	input := `
Host test
    HOSTNAME example.com
    User root
    PORT 2222
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	if config.Hosts[0].Config.Hostname != "example.com" {
		t.Errorf("Expected hostname 'example.com', got '%s'", config.Hosts[0].Config.Hostname)
	}
	if config.Hosts[0].Config.Port != 2222 {
		t.Errorf("Expected port 2222, got %d", config.Hosts[0].Config.Port)
	}
}

func TestParse_MultilineValues(t *testing.T) {
	// Some SSH config options can have multiline values (like LocalCommand with continuation)
	input := `
Host test
    LocalCommand "echo hello && echo world"
    ProxyCommand ssh -W %h:%p jump-host
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	if !strings.Contains(config.Hosts[0].Config.ProxyCommand, "ssh -W") {
		t.Errorf("Expected ProxyCommand to contain 'ssh -W', got '%s'", config.Hosts[0].Config.ProxyCommand)
	}
}

func TestParse_EmptyHostBlock(t *testing.T) {
	input := `
Host empty

Host filled
    User root
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	if len(config.Hosts) != 2 {
		t.Fatalf("Expected 2 hosts, got %d", len(config.Hosts))
	}

	if config.Hosts[0].Config.User != "" {
		t.Errorf("Expected empty user for empty block, got '%s'", config.Hosts[0].Config.User)
	}
}

func TestParse_ComplexConfig(t *testing.T) {
	// Test a complex, realistic SSH config
	// Note: In SSH config, more specific hosts should come first, global defaults last
	input := `
# Specific production server (most specific)
Host prod.work.example.com
    Hostname 10.0.1.100
    User prodadmin

# Work servers
Host *.work.example.com
    User workuser
    Port 2222
    IdentityFile ~/.ssh/work_key
    ForwardAgent yes

# Jump host configuration
Host jump
    Hostname jump.example.com
    User jumpuser
    Port 2222

Host *.internal
    ProxyCommand ssh -W %h:%p jump
    User internaluser

# Global defaults (least specific, must be last)
Host *
    User defaultuser
    Port 22
    IdentityFile ~/.ssh/id_rsa
    ServerAliveInterval 60
    ServerAliveCountMax 3
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	if len(config.Hosts) != 5 {
		t.Fatalf("Expected 5 host blocks, got %d", len(config.Hosts))
	}

	// Test GetConfigForHost for various scenarios
	scenarios := []struct {
		host        string
		expectUser  string
		expectPort  int
		expectIdent int // number of identity files
	}{
		{"random-host", "defaultuser", 22, 1},
		{"web.work.example.com", "workuser", 2222, 2},   // work_key from *.work.example.com, id_rsa from *
		{"prod.work.example.com", "prodadmin", 2222, 2}, // prod.work.example.com doesn't set IdentityFile, gets both
		{"server.internal", "internaluser", 22, 1},
	}

	for _, s := range scenarios {
		opts := config.GetConfigForHost(s.host)
		if opts.User != s.expectUser {
			t.Errorf("Host %q: expected user %q, got %q", s.host, s.expectUser, opts.User)
		}
		if opts.Port != s.expectPort {
			t.Errorf("Host %q: expected port %d, got %d", s.host, s.expectPort, opts.Port)
		}
		if len(opts.IdentityFile) != s.expectIdent {
			t.Errorf("Host %q: expected %d identity files, got %d", s.host, s.expectIdent, len(opts.IdentityFile))
		}
	}
}

func TestExpandTokens_Hash(t *testing.T) {
	// Test %C token (connection hash)
	opts := &SSHOptions{
		Hostname: "example.com",
		User:     "testuser",
		Port:     2222,
	}

	result := expandTokens("/tmp/%C.sock", opts)

	// Should be a hash (8 hex characters)
	if !strings.HasSuffix(result, ".sock") {
		t.Errorf("Expected result to end with .sock, got %s", result)
	}
	if strings.Contains(result, "%") {
		t.Errorf("Result should not contain %%, got %s", result)
	}
}
