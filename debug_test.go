package sshconf

import (
	"testing"
)

func TestDebugMatching(t *testing.T) {
	configStr := `
Host prod.work.example.com
    User prodadmin

Host *.work.example.com
    User workuser

Host *
    User defaultuser
`
	config, _ := ParseString(configStr)
	
	t.Logf("Number of hosts: %d", len(config.Hosts))
	for i, h := range config.Hosts {
		t.Logf("Host %d: Pattern=%s, User=%s", i, h.Pattern, h.Config.User)
		t.Logf("  Patterns: %+v", h.Patterns)
		t.Logf("  Matches prod.work.example.com: %v", h.Matches("prod.work.example.com"))
	}
	
	opts := config.GetConfigForHost("prod.work.example.com")
	t.Logf("Result User: %s", opts.User)
}
