package sshconf

import (
	"strings"
	"testing"
)

func TestLoadTestCases_BasicSimple(t *testing.T) {
	config, err := ParseFile("test_cases/basic/simple.conf")
	if err != nil {
		t.Fatalf("Failed to parse simple.conf: %v", err)
	}

	// Test simple host
	opts := config.GetHostConfig("simple")
	if opts.Hostname != "simple.example.com" {
		t.Errorf("Expected Hostname='simple.example.com', got '%s'", opts.Hostname)
	}
	if opts.User != "admin" {
		t.Errorf("Expected User='admin', got '%s'", opts.User)
	}
	if opts.Port != 2222 {
		t.Errorf("Expected Port=2222, got %d", opts.Port)
	}

	// Test web host (no port specified, should get default)
	opts = config.GetHostConfig("web")
	if opts.User != "webuser" {
		t.Errorf("Expected User='webuser', got '%s'", opts.User)
	}
	if opts.Port != 22 { // Should get default from Host *
		t.Errorf("Expected Port=22 (default), got %d", opts.Port)
	}

	// Test db host
	opts = config.GetHostConfig("db")
	if opts.User != "dbadmin" {
		t.Errorf("Expected User='dbadmin', got '%s'", opts.User)
	}
	if opts.Port != 3306 {
		t.Errorf("Expected Port=3306, got %d", opts.Port)
	}

	// Test unknown host (should get defaults)
	opts = config.GetHostConfig("unknown")
	if opts.User != "defaultuser" {
		t.Errorf("Expected User='defaultuser', got '%s'", opts.User)
	}
	if opts.Port != 22 {
		t.Errorf("Expected Port=22, got %d", opts.Port)
	}
}

func TestLoadTestCases_Wildcards(t *testing.T) {
	config, err := ParseFile("test_cases/basic/wildcards.conf")
	if err != nil {
		t.Fatalf("Failed to parse wildcards.conf: %v", err)
	}

	tests := []struct {
		host        string
		wantUser    string
		wantPort    int
		wantForward bool
	}{
		{"prod.server.example.com", "prodadmin", 0, false},          // Specific match
		{"dev.example.com", "exampleuser", 2222, true},              // Wildcard match
		{"api.staging.company.com", "staginguser", 2223, false},     // staging wildcard
		{"app.internal.company.com", "internaluser", 0, false},      // internal wildcard
		{"secure.internal.company.com", "secureadmin", 2224, false}, // Excluded from negated
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			opts := config.GetHostConfig(tt.host)
			if opts.User != tt.wantUser {
				t.Errorf("User: want '%s', got '%s'", tt.wantUser, opts.User)
			}
			if tt.wantPort != 0 && opts.Port != tt.wantPort {
				t.Errorf("Port: want %d, got %d", tt.wantPort, opts.Port)
			}
			if tt.wantForward && opts.ForwardAgent != "yes" {
				t.Errorf("ForwardAgent: want 'yes', got '%s'", opts.ForwardAgent)
			}
		})
	}
}

func TestLoadTestCases_Include(t *testing.T) {
	config, err := ParseFile("test_cases/basic/include_main.conf")
	if err != nil {
		t.Fatalf("Failed to parse include_main.conf: %v", err)
	}

	// Should have main, included1, included2, after-include
	if len(config.Hosts) != 4 {
		t.Fatalf("Expected 4 hosts, got %d", len(config.Hosts))
	}

	// Test main host
	opts := config.GetHostConfig("main")
	if opts.User != "mainuser" {
		t.Errorf("Expected User='mainuser', got '%s'", opts.User)
	}

	// Test included hosts
	opts = config.GetHostConfig("included1")
	if opts.User != "included1user" {
		t.Errorf("Expected User='included1user', got '%s'", opts.User)
	}
	if opts.Port != 2222 {
		t.Errorf("Expected Port=2222, got %d", opts.Port)
	}

	opts = config.GetHostConfig("included2")
	if opts.User != "included2user" {
		t.Errorf("Expected User='included2user', got '%s'", opts.User)
	}
	if opts.Port != 2223 {
		t.Errorf("Expected Port=2223, got %d", opts.Port)
	}

	// Test after-include
	opts = config.GetHostConfig("after-include")
	if opts.User != "afteruser" {
		t.Errorf("Expected User='afteruser', got '%s'", opts.User)
	}
}

func TestLoadTestCases_Tokens(t *testing.T) {
	config, err := ParseFile("test_cases/advanced/tokens.conf")
	if err != nil {
		t.Fatalf("Failed to parse tokens.conf: %v", err)
	}

	// Test server1 with token expansion
	opts := config.GetHostConfig("server1")

	// ControlPath should have tokens expanded
	if !strings.Contains(opts.ControlPath, "server1.example.com") {
		t.Errorf("ControlPath should contain expanded hostname, got '%s'", opts.ControlPath)
	}

	// LocalCommand should have tokens expanded
	if !strings.Contains(opts.LocalCommand, "server1.example.com") {
		t.Errorf("LocalCommand should contain expanded hostname, got '%s'", opts.LocalCommand)
	}

	// Test server2 with path expansion
	opts = config.GetHostConfig("server2")

	// IdentityFile should have ~ expanded (partial check)
	if !strings.HasPrefix(opts.IdentityFile[0], "/") {
		t.Errorf("IdentityFile should be absolute path after expansion, got '%s'", opts.IdentityFile[0])
	}
}

func TestLoadTestCases_Enterprise(t *testing.T) {
	config, err := ParseFile("test_cases/real_world/enterprise.conf")
	if err != nil {
		t.Fatalf("Failed to parse enterprise.conf: %v", err)
	}

	// Test bastion host
	opts := config.GetHostConfig("bastion")
	if opts.Hostname != "bastion.company.com" {
		t.Errorf("Expected Hostname='bastion.company.com', got '%s'", opts.Hostname)
	}
	if opts.Port != 2222 {
		t.Errorf("Expected Port=2222, got %d", opts.Port)
	}
	if opts.ControlMaster != "auto" {
		t.Errorf("Expected ControlMaster='auto', got '%s'", opts.ControlMaster)
	}

	// Test production database
	opts = config.GetHostConfig("prod-db")
	if opts.Hostname != "prod-db.internal.company.com" {
		t.Errorf("Expected Hostname='prod-db.internal.company.com', got '%s'", opts.Hostname)
	}
	if !strings.Contains(opts.ProxyCommand, "bastion") {
		t.Errorf("Expected ProxyCommand to contain 'bastion', got '%s'", opts.ProxyCommand)
	}

	// Test prod-app server (should match prod-* pattern)
	opts = config.GetHostConfig("prod-app")
	if opts.User != "produser" {
		t.Errorf("Expected User='produser', got '%s'", opts.User)
	}
	if !strings.Contains(opts.ProxyCommand, "bastion") {
		t.Errorf("Expected ProxyCommand from prod-* pattern, got '%s'", opts.ProxyCommand)
	}

	// Test staging server
	opts = config.GetHostConfig("staging-web")
	// Hostname should be expanded with %h
	if !strings.Contains(opts.Hostname, "staging-web.staging.company.com") {
		t.Errorf("Expected Hostname to contain expanded staging name, got '%s'", opts.Hostname)
	}
	if opts.Port != 2222 {
		t.Errorf("Expected Port=2222, got %d", opts.Port)
	}

	// Test GitHub
	opts = config.GetHostConfig("github.com")
	if opts.User != "git" {
		t.Errorf("Expected User='git', got '%s'", opts.User)
	}
	if opts.Hostname != "github.com" {
		t.Errorf("Expected Hostname='github.com', got '%s'", opts.Hostname)
	}
}
