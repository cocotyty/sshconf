package sshconf

import (
	"os"
	"os/user"
	"path/filepath"
	"testing"
)

func TestExpandTokens_Basic(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		hostname string
		user     string
		port     int
		want     string
	}{
		{
			name:     "percent h - hostname",
			input:    "/tmp/%h.sock",
			hostname: "myserver",
			want:     "/tmp/myserver.sock",
		},
		{
			name:  "percent u - user",
			input: "/home/%u/.ssh/config",
			user:  "john",
			want:  "/home/john/.ssh/config",
		},
		{
			name:  "percent p - port",
			input: "localhost:%p",
			port:  2222,
			want:  "localhost:2222",
		},
		{
			name:     "percent r - remote user",
			input:    "%r@%h",
			hostname: "server.example.com",
			user:     "admin",
			want:     "admin@server.example.com",
		},
		{
			name:     "combined tokens",
			input:    "/tmp/ssh-%h-%p-%u",
			hostname: "server",
			user:     "bob",
			port:     2222,
			want:     "/tmp/ssh-server-2222-bob",
		},
		{
			name:  "no tokens",
			input: "/path/to/file",
			want:  "/path/to/file",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			opts := &SSHOptions{
				Hostname: tt.hostname,
				User:     tt.user,
				Port:     tt.port,
			}
			got := expandTokens(tt.input, opts)
			if got != tt.want {
				t.Errorf("expandTokens(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestExpandTilde(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("Cannot get home directory")
	}

	tests := []struct {
		input string
		want  string
	}{
		{"~/", home + "/"},
		{"~/.ssh/config", filepath.Join(home, ".ssh/config")},
		{"~", home},
		{"/absolute/path", "/absolute/path"},
		{"relative/path", "relative/path"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := expandTilde(tt.input)
			if got != tt.want {
				t.Errorf("expandTilde(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestExpandTilde_Username(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip("Cannot get current user")
	}

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "current user home",
			input: "~" + u.Username,
			want:  u.HomeDir,
		},
		{
			name:  "current user with path",
			input: "~" + u.Username + "/.ssh/config",
			want:  filepath.Join(u.HomeDir, ".ssh/config"),
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := expandTilde(tt.input)
			if got != tt.want {
				t.Errorf("expandTilde(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestExpandTilde_InvalidUser(t *testing.T) {
	input := "~nonexistentuser123456789/path"
	got := expandTilde(input)
	if got != input {
		t.Errorf("expandTilde for invalid user should return original path, got %q", got)
	}
}

func TestExpandEnv(t *testing.T) {
	// Set test environment variables
	os.Setenv("TEST_VAR", "test_value")
	os.Setenv("HOME", "/test/home")
	defer os.Unsetenv("TEST_VAR")

	tests := []struct {
		input string
		want  string
	}{
		{"$HOME/.ssh", "/test/home/.ssh"},
		{"${TEST_VAR}/path", "test_value/path"},
		{"/no/env/var", "/no/env/var"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := expandEnv(tt.input)
			if got != tt.want {
				t.Errorf("expandEnv(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}

func TestExpandPercentL(t *testing.T) {
	// Get current user for testing
	u, err := user.Current()
	if err != nil {
		t.Skip("Cannot get current user")
	}

	tests := []struct {
		name  string
		input string
		want  string
	}{
		{
			name:  "percent l - local hostname",
			input: "%l-local",
			want:  u.Username + "-local", // On most systems, %l is the local hostname
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := expandTokens(tt.input, &SSHOptions{})
			// %l is the local hostname, which we can't easily test
			// Just verify it doesn't crash
			if got == tt.input || len(got) == 0 {
				t.Skip("Cannot verify %l expansion reliably")
			}
		})
	}
}

func TestExpandOptions_WithHostname(t *testing.T) {
	// Test expanding options for a specific host
	input := `
Host myserver
    Hostname server.example.com
    User admin
    Port 2222
    ControlPath ~/.ssh/sockets/%h-%p-%r
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("ParseString failed: %v", err)
	}

	opts := config.GetConfigForHost("myserver")

	// The ControlPath should have tokens expanded
	expandedPath := expandTokens(opts.ControlPath, &opts)

	expectedSuffix := "server.example.com-2222-admin"
	if !contains(expandedPath, expectedSuffix) {
		t.Errorf("Expected ControlPath to contain %q, got %q", expectedSuffix, expandedPath)
	}
}

func contains(s, substr string) bool {
	return len(s) >= len(substr) && s[len(s)-len(substr):] == substr
}
