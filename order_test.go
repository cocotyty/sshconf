package sshconf

import (
	"testing"
)

// Test to verify SSH config "first match wins" semantics
func TestConfigOrder_FirstMatchWins(t *testing.T) {
	// Config A: Host * first (wrong order)
	configA := `
Host *
    User defaultuser
    Port 22

Host specific.example.com
    User specificuser
    Port 2222
`
	
	// Config B: Specific host first (correct order)  
	configB := `
Host specific.example.com
    User specificuser
    Port 2222

Host *
    User defaultuser
    Port 22
`
	
	// Parse both
	confA, _ := ParseString(configA)
	confB, _ := ParseString(configB)
	
	// Test Config A (wrong order)
	optsA := confA.GetConfigForHost("specific.example.com")
	t.Logf("Config A (Host * first): User=%s, Port=%d", optsA.User, optsA.Port)
	// With wrong order, Host * matches first and sets values
	if optsA.User != "defaultuser" {
		t.Errorf("Config A: Expected User='defaultuser' (first match), got '%s'", optsA.User)
	}
	
	// Test Config B (correct order)
	optsB := confB.GetConfigForHost("specific.example.com")
	t.Logf("Config B (specific first): User=%s, Port=%d", optsB.User, optsB.Port)
	// With correct order, specific host matches first
	if optsB.User != "specificuser" {
		t.Errorf("Config B: Expected User='specificuser' (first match), got '%s'", optsB.User)
	}
}
