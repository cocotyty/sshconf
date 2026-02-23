package sshconf

import (
	"strings"
	"testing"
)

func TestMatchPattern_ExactMatch(t *testing.T) {
	tests := []struct {
		pattern  string
		hostname string
		want     bool
	}{
		{"myserver", "myserver", true},
		{"myserver", "otherserver", false},
		{"192.168.1.1", "192.168.1.1", true},
		{"192.168.1.1", "192.168.1.2", false},
	}

	for _, tt := range tests {
		got := matchPattern(tt.pattern, tt.hostname)
		if got != tt.want {
			t.Errorf("matchPattern(%q, %q) = %v, want %v", tt.pattern, tt.hostname, got, tt.want)
		}
	}
}

func TestMatchPattern_Wildcard(t *testing.T) {
	tests := []struct {
		pattern  string
		hostname string
		want     bool
	}{
		{"*.example.com", "www.example.com", true},
		{"*.example.com", "mail.example.com", true},
		{"*.example.com", "example.com", false},
		{"*.example.com", "sub.domain.example.com", true},
		{"server*", "server1", true},
		{"server*", "server-prod", true},
		{"server*", "myserver", false},
		{"*", "anything", true},
		{"*", "", true},
	}

	for _, tt := range tests {
		got := matchPattern(tt.pattern, tt.hostname)
		if got != tt.want {
			t.Errorf("matchPattern(%q, %q) = %v, want %v", tt.pattern, tt.hostname, got, tt.want)
		}
	}
}

func TestMatchPattern_QuestionMark(t *testing.T) {
	tests := []struct {
		pattern  string
		hostname string
		want     bool
	}{
		{"server?", "server1", true},
		{"server?", "serverA", true},
		{"server?", "server", false},
		{"server?", "server12", false},
		{"?", "a", true},
		{"?", "ab", false},
	}

	for _, tt := range tests {
		got := matchPattern(tt.pattern, tt.hostname)
		if got != tt.want {
			t.Errorf("matchPattern(%q, %q) = %v, want %v", tt.pattern, tt.hostname, got, tt.want)
		}
	}
}

func TestHostConfig_Matches(t *testing.T) {
	tests := []struct {
		name     string
		patterns []Pattern
		hostname string
		want     bool
	}{
		{
			name:     "single positive match",
			patterns: []Pattern{{Value: "myserver", Negated: false}},
			hostname: "myserver",
			want:     true,
		},
		{
			name:     "single positive no match",
			patterns: []Pattern{{Value: "myserver", Negated: false}},
			hostname: "otherserver",
			want:     false,
		},
		{
			name: "negated pattern excluded",
			patterns: []Pattern{
				{Value: "*.example.com", Negated: false},
				{Value: "secret.example.com", Negated: true},
			},
			hostname: "www.example.com",
			want:     true,
		},
		{
			name: "negated pattern matched",
			patterns: []Pattern{
				{Value: "*.example.com", Negated: false},
				{Value: "secret.example.com", Negated: true},
			},
			hostname: "secret.example.com",
			want:     false,
		},
		{
			name:     "wildcard match",
			patterns: []Pattern{{Value: "*", Negated: false}},
			hostname: "anything",
			want:     true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			hc := HostConfig{Patterns: tt.patterns}
			got := hc.Matches(tt.hostname)
			if got != tt.want {
				t.Errorf("HostConfig.Matches(%q) = %v, want %v", tt.hostname, got, tt.want)
			}
		})
	}
}

func TestConfig_GetConfigForHost(t *testing.T) {
	input := `
Host specific-server
    Hostname 192.168.1.100
    User specificuser

Host db.prod.example.com
    User dbadmin

Host *.prod.example.com
    User produser
    Port 2222

Host *
    User default
    Port 22
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	tests := []struct {
		hostname string
		wantUser string
		wantPort int
	}{
		// Global defaults
		{"unknown-host", "default", 22},
		// Wildcard match
		{"web.prod.example.com", "produser", 2222},
		// Specific override
		{"db.prod.example.com", "dbadmin", 2222},
		// Exact match
		{"specific-server", "specificuser", 22},
	}

	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			opts := config.GetConfigForHost(tt.hostname)
			if opts.User != tt.wantUser {
				t.Errorf("User = %q, want %q", opts.User, tt.wantUser)
			}
			if opts.Port != tt.wantPort {
				t.Errorf("Port = %d, want %d", opts.Port, tt.wantPort)
			}
		})
	}
}

func TestConfig_GetConfigForHost_FirstWins(t *testing.T) {
	// SSH config uses first-match semantics
	input := `
Host *.example.com
    User first

Host *.example.com
    User second
`
	config, err := Parse(strings.NewReader(input))
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("test.example.com")
	if opts.User != "first" {
		t.Errorf("Expected 'first' user (first match wins), got %q", opts.User)
	}
}
