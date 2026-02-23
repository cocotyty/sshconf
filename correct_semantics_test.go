package sshconf

import (
	"testing"
)

// Test: Correct understanding of SSH config semantics
// "for each parameter, the first obtained value will be used"
// This means:
// - Process Host blocks in file order
// - For each Host block that matches the target:
//   - For each parameter in that block:
//     - If that parameter hasn't been set yet, set it
//     - If already set, skip it
//
// So if Host * comes first with User and Port, they will be set first
// and subsequent Host blocks cannot override them.
//
// But if Host * only sets Port, then User can be set by later blocks.

func TestCorrectSemantics_HostStarOnlyPort(t *testing.T) {
	// Host * only sets Port, so User can be set by later blocks
	config := `
Host *
    Port 22

Host *.work.example.com
    Port 2222
    User workuser
`
	c, err := ParseString(config)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	tests := []struct {
		host     string
		wantUser string
		wantPort int
	}{
		{
			host:     "unknown.com",
			wantUser: "", // Not set by any block
			wantPort: 22, // From Host *
		},
		{
			host:     "dev.work.example.com",
			wantUser: "workuser", // From *.work.example.com (first time User is set)
			wantPort: 22,         // From Host * (already set, not overridden)
		},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			opts := c.GetConfigForHost(tt.host)

			if opts.User != tt.wantUser {
				t.Errorf("User: want '%s', got '%s'", tt.wantUser, opts.User)
			}
			if opts.Port != tt.wantPort {
				t.Errorf("Port: want %d, got %d", tt.wantPort, opts.Port)
			}
		})
	}
}

func TestCorrectSemantics_HostStarWithUserAndPort(t *testing.T) {
	// Host * sets both User and Port, so subsequent blocks cannot override
	config := `
Host *
    User defaultuser
    Port 22

Host *.work.example.com
    Port 2222
    User workuser
`
	c, err := ParseString(config)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	tests := []struct {
		host     string
		wantUser string
		wantPort int
	}{
		{
			host:     "unknown.com",
			wantUser: "defaultuser",
			wantPort: 22,
		},
		{
			host:     "dev.work.example.com",
			wantUser: "defaultuser", // From Host * (already set, not overridden)
			wantPort: 22,            // From Host * (already set, not overridden)
		},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			opts := c.GetConfigForHost(tt.host)

			if opts.User != tt.wantUser {
				t.Errorf("User: want '%s', got '%s'", tt.wantUser, opts.User)
			}
			if opts.Port != tt.wantPort {
				t.Errorf("Port: want %d, got %d", tt.wantPort, opts.Port)
			}
		})
	}
}

func TestCorrectSemantics_SpecificFirst(t *testing.T) {
	// Specific hosts first - they can set their own values
	// Then Host * provides defaults for unspecified parameters
	config := `
Host prod.example.com
    User produser
    Port 2222

Host *.example.com
    User exampleuser
    Port 8080

Host *
    User defaultuser
    Port 22
`
	c, err := ParseString(config)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	tests := []struct {
		host     string
		wantUser string
		wantPort int
	}{
		{
			host:     "prod.example.com",
			wantUser: "produser",
			wantPort: 2222,
		},
		{
			host:     "dev.example.com",
			wantUser: "exampleuser", // From *.example.com (first match)
			wantPort: 8080,          // From *.example.com (first match)
		},
		{
			host:     "other.com",
			wantUser: "defaultuser",
			wantPort: 22,
		},
	}

	for _, tt := range tests {
		t.Run(tt.host, func(t *testing.T) {
			opts := c.GetConfigForHost(tt.host)

			if opts.User != tt.wantUser {
				t.Errorf("User: want '%s', got '%s'", tt.wantUser, opts.User)
			}
			if opts.Port != tt.wantPort {
				t.Errorf("Port: want %d, got %d", tt.wantPort, opts.Port)
			}
		})
	}
}

// Test: Multiple parameters, some set early, some set later
func TestCorrectSemantics_MixedParameters(t *testing.T) {
	config := `
Host *
    User defaultuser
    Port 22
    IdentityFile ~/.ssh/id_rsa

Host *.work.com
    User workuser
    ForwardAgent yes

Host specific.work.com
    Port 2222
    IdentityFile ~/.ssh/specific_key
`
	c, err := ParseString(config)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	// Test specific.work.com
	opts := c.GetConfigForHost("specific.work.com")

	// User: Host * sets it first (defaultuser), so workuser cannot override
	if opts.User != "defaultuser" {
		t.Errorf("User: want 'defaultuser' (set by Host *), got '%s'", opts.User)
	}

	// Port: Host * sets it first (22), but specific.work.com should be able to set it?
	// No! Port is set by Host *, so specific.work.com cannot override
	// Wait, but Host * matches specific.work.com, so Port=22 is set
	// Then specific.work.com also matches, but Port is already set
	if opts.Port != 22 {
		t.Errorf("Port: want 22 (set by Host *), got %d", opts.Port)
	}

	// IdentityFile: Host * sets it first, so specific_key cannot override primary
	// But IdentityFile is a list, so it accumulates
	if len(opts.IdentityFile) == 0 {
		t.Errorf("Expected at least one IdentityFile")
	}

	// ForwardAgent: Not set by Host *, so *.work.com can set it
	if opts.ForwardAgent != "yes" {
		t.Errorf("ForwardAgent: want 'yes' (set by *.work.com), got '%s'", opts.ForwardAgent)
	}
}
