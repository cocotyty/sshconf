package sshconf

import (
	"strings"
	"testing"
)

func TestParse_BasicHost(t *testing.T) {
	input := `
Host myserver
    Hostname 192.168.1.1
    User root
    Port 2222
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts) != 1 {
		t.Fatalf("Expected 1 host, got %d", len(config.Hosts))
	}

	host := config.Hosts[0]
	if host.Pattern != "myserver" {
		t.Errorf("Expected pattern 'myserver', got '%s'", host.Pattern)
	}
	if host.Config.Hostname != "192.168.1.1" {
		t.Errorf("Expected hostname '192.168.1.1', got '%s'", host.Config.Hostname)
	}
	if host.Config.User != "root" {
		t.Errorf("Expected user 'root', got '%s'", host.Config.User)
	}
	if host.Config.Port != 2222 {
		t.Errorf("Expected port 2222, got %d", host.Config.Port)
	}
}

func TestParse_MultipleHosts(t *testing.T) {
	input := `
Host server1
    Hostname 192.168.1.1
    User admin

Host server2
    Hostname 192.168.1.2
    User root
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts) != 2 {
		t.Fatalf("Expected 2 hosts, got %d", len(config.Hosts))
	}
}

func TestParse_GlobalDefaults(t *testing.T) {
	input := `
Host *
    User defaultuser
    Port 22

Host specific
    Hostname specific.example.com
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts) != 2 {
		t.Fatalf("Expected 2 hosts, got %d", len(config.Hosts))
	}

	// Check global defaults
	global := config.Hosts[0]
	if global.Pattern != "*" {
		t.Errorf("Expected pattern '*', got '%s'", global.Pattern)
	}
}

func TestParse_CommentsAndEmptyLines(t *testing.T) {
	input := `
# This is a comment
Host test

    # Another comment
    User testuser

`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts) != 1 {
		t.Fatalf("Expected 1 host, got %d", len(config.Hosts))
	}

	if config.Hosts[0].Config.User != "testuser" {
		t.Errorf("Expected user 'testuser', got '%s'", config.Hosts[0].Config.User)
	}
}

func TestParse_QuotedValues(t *testing.T) {
	input := `
Host test
    IdentityFile "/path with spaces/key"
    LocalCommand "echo hello world"
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts[0].Config.IdentityFile) != 1 {
		t.Fatalf("Expected 1 identity file, got %d", len(config.Hosts[0].Config.IdentityFile))
	}

	if config.Hosts[0].Config.IdentityFile[0] != "/path with spaces/key" {
		t.Errorf("Expected quoted path, got '%s'", config.Hosts[0].Config.IdentityFile[0])
	}
}

func TestParse_KeyWithEquals(t *testing.T) {
	input := `
Host test
    Hostname=example.com
    Port=2222
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if config.Hosts[0].Config.Hostname != "example.com" {
		t.Errorf("Expected hostname 'example.com', got '%s'", config.Hosts[0].Config.Hostname)
	}
	if config.Hosts[0].Config.Port != 2222 {
		t.Errorf("Expected port 2222, got %d", config.Hosts[0].Config.Port)
	}
}

func TestParse_MultipleValues(t *testing.T) {
	input := `
Host test
    IdentityFile ~/.ssh/id_rsa
    IdentityFile ~/.ssh/id_ed25519
    CertificateFile ~/.ssh/id_rsa-cert.pub
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts[0].Config.IdentityFile) != 2 {
		t.Errorf("Expected 2 identity files, got %d", len(config.Hosts[0].Config.IdentityFile))
	}
}

func TestParse_NegatedPatterns(t *testing.T) {
	input := `
Host *.example.com !*.secret.example.com
    User admin
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts[0].Patterns) != 2 {
		t.Fatalf("Expected 2 patterns, got %d", len(config.Hosts[0].Patterns))
	}

	if config.Hosts[0].Patterns[1].Negated != true {
		t.Errorf("Expected second pattern to be negated")
	}
}
