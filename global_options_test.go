package sshconf

import (
	"testing"
)

func TestGlobalOptions(t *testing.T) {
	config := `
AddKeysToAgent yes
ForwardAgent yes

Host *
    User defaultuser

Host specific
    HostName specific.example.com
`
	cfg, err := ParseString(config)
	if err != nil {
		t.Fatalf("Failed to parse config with global options: %v", err)
	}

	// Check global options
	if cfg.GlobalOptions.AddKeysToAgent != "yes" {
		t.Errorf("Expected GlobalOptions.AddKeysToAgent = 'yes', got '%s'", cfg.GlobalOptions.AddKeysToAgent)
	}
	if cfg.GlobalOptions.ForwardAgent != "yes" {
		t.Errorf("Expected GlobalOptions.ForwardAgent = 'yes', got '%s'", cfg.GlobalOptions.ForwardAgent)
	}

	// Check that we have the hosts
	if len(cfg.Hosts) != 2 {
		t.Errorf("Expected 2 hosts, got %d", len(cfg.Hosts))
	}

	t.Logf("Global options parsed successfully!")
	t.Logf("AddKeysToAgent: %s", cfg.GlobalOptions.AddKeysToAgent)
	t.Logf("ForwardAgent: %s", cfg.GlobalOptions.ForwardAgent)
}
