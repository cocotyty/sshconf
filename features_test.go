package sshconf

import (
	"net"
	"os"
	"os/user"
	"strings"
	"testing"
)

func TestTristate_ParseTristate(t *testing.T) {
	tests := []struct {
		input string
		want  Tristate
	}{
		{"yes", Yes},
		{"YES", Yes},
		{"Yes", Yes},
		{"true", Yes},
		{"1", Yes},
		{"no", No},
		{"NO", No},
		{"false", No},
		{"0", No},
		{"", Unset},
		{"maybe", Unset},
		{"unknown", Unset},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			got := ParseTristate(tt.input)
			if got != tt.want {
				t.Errorf("ParseTristate(%q) = %v, want %v", tt.input, got, tt.want)
			}
		})
	}
}

func TestTristate_Bool(t *testing.T) {
	if Unset.Bool() != false {
		t.Error("Unset.Bool() should be false")
	}
	if No.Bool() != false {
		t.Error("No.Bool() should be false")
	}
	if Yes.Bool() != true {
		t.Error("Yes.Bool() should be true")
	}
}

func TestTristate_IsSet(t *testing.T) {
	if Unset.IsSet() != false {
		t.Error("Unset.IsSet() should be false")
	}
	if No.IsSet() != true {
		t.Error("No.IsSet() should be true")
	}
	if Yes.IsSet() != true {
		t.Error("Yes.IsSet() should be true")
	}
}

func TestBooleanMerge_FirstWins(t *testing.T) {
	input := `
Host first
    PasswordAuthentication no
    Compression yes

Host *
    PasswordAuthentication yes
    Compression no
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("first")

	if opts.PasswordAuthentication != No {
		t.Errorf("PasswordAuthentication should be No (first wins), got %v", opts.PasswordAuthentication)
	}
	if opts.Compression != Yes {
		t.Errorf("Compression should be Yes (first wins), got %v", opts.Compression)
	}
}

func TestBooleanMerge_Default(t *testing.T) {
	input := `
Host specific
    Hostname specific.example.com

Host *
    Compression yes
    ForwardX11 no
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("specific")

	if opts.Hostname != "specific.example.com" {
		t.Errorf("Hostname should be specific.example.com, got %s", opts.Hostname)
	}
	if opts.Compression != Yes {
		t.Errorf("Compression should be Yes from wildcard, got %v", opts.Compression)
	}
	if opts.ForwardX11 != No {
		t.Errorf("ForwardX11 should be No from wildcard, got %v", opts.ForwardX11)
	}
}

func TestBooleanExplicitNo(t *testing.T) {
	input := `
Host explicit-no
    PasswordAuthentication no

Host explicit-no
    PasswordAuthentication yes
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("explicit-no")

	if opts.PasswordAuthentication != No {
		t.Errorf("PasswordAuthentication should be No (first explicit no wins), got %v", opts.PasswordAuthentication)
	}
}

func TestMatchCondition_Parse(t *testing.T) {
	tests := []struct {
		input    string
		wantLen  int
		wantType string
	}{
		{"all", 1, "all"},
		{"canonical", 1, "canonical"},
		{"final", 1, "final"},
		{"host *.example.com", 1, "host"},
		{"originalhost server", 1, "originalhost"},
		{"user admin", 1, "user"},
		{"localuser bob", 1, "localuser"},
		{"exec /usr/bin/test.sh", 1, "exec"},
		{"host server user admin", 2, "host"},
		{"!host excluded", 1, "host"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			conds := parseMatchConditions(tt.input)
			if len(conds) != tt.wantLen {
				t.Errorf("parseMatchConditions(%q) returned %d conditions, want %d", tt.input, len(conds), tt.wantLen)
				return
			}
			if len(conds) > 0 && conds[0].Type != tt.wantType {
				t.Errorf("First condition type = %q, want %q", conds[0].Type, tt.wantType)
			}
		})
	}
}

func TestMatchCondition_Negated(t *testing.T) {
	conds := parseMatchConditions("!host excluded")
	if len(conds) != 1 {
		t.Fatalf("Expected 1 condition, got %d", len(conds))
	}
	if !conds[0].Negated {
		t.Error("Condition should be negated")
	}
	if conds[0].Type != "host" {
		t.Errorf("Type should be 'host', got %q", conds[0].Type)
	}
}

func TestMatchBlock_Basic(t *testing.T) {
	input := `
Host server1
    Hostname 192.168.1.1

Match host server2
    User specialuser
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts1 := config.GetConfigForHost("server1")
	if opts1.User != "" {
		t.Errorf("server1 should have no user set, got %q", opts1.User)
	}
	if opts1.Hostname != "192.168.1.1" {
		t.Errorf("server1 hostname should be 192.168.1.1, got %q", opts1.Hostname)
	}
}

func TestExpandTokens_HomeDir(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("Cannot get home directory")
	}

	opts := &SSHOptions{}
	result := expandTokens("%d/.ssh/config", opts)
	if result != home+"/.ssh/config" {
		t.Errorf("expandTokens %%d = %q, want %q", result, home+"/.ssh/config")
	}
}

func TestExpandTokens_LocalHostnameFirstPart(t *testing.T) {
	hostname, err := os.Hostname()
	if err != nil {
		t.Skip("Cannot get hostname")
	}

	opts := &SSHOptions{}
	result := expandTokens("%L", opts)

	expectedFirstPart := hostname
	if idx := strings.Index(hostname, "."); idx > 0 {
		expectedFirstPart = hostname[:idx]
	}

	if result != expectedFirstPart {
		t.Errorf("expandTokens %%L = %q, want %q", result, expectedFirstPart)
	}
}

func TestExpandTokens_OriginalHostname(t *testing.T) {
	opts := &SSHOptions{
		Hostname: "actual.example.com",
	}
	result := expandTokens("%n", opts)
	if result != "actual.example.com" {
		t.Errorf("expandTokens %%n = %q, want %q", result, "actual.example.com")
	}
}

func TestExpandTokens_AllTokens(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip("Cannot get current user")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		t.Skip("Cannot get home directory")
	}

	opts := &SSHOptions{
		Hostname: "server.example.com",
		User:     "admin",
		Port:     2222,
	}

	tests := []struct {
		token    string
		contains string
	}{
		{"%h", "server.example.com"},
		{"%p", "2222"},
		{"%r", "admin"},
		{"%u", "admin"},
		{"%d", home},
		{"%i", u.Uid},
	}

	for _, tt := range tests {
		t.Run(tt.token, func(t *testing.T) {
			result := expandTokens(tt.token, opts)
			if !strings.Contains(result, tt.contains) {
				t.Errorf("expandTokens(%q) = %q, should contain %q", tt.token, result, tt.contains)
			}
		})
	}
}

func TestIgnoreUnknown(t *testing.T) {
	input := `
Host test
    IgnoreUnknown SomeUnknownOption, AnotherUnknown
    SomeUnknownOption value1
    ValidOption value2
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("test")

	if len(opts.IgnoreUnknown) != 2 {
		t.Errorf("Expected 2 IgnoreUnknown patterns, got %d", len(opts.IgnoreUnknown))
	}

	if _, exists := opts.UnknownOptions["someunknownoption"]; exists {
		t.Error("SomeUnknownOption should have been ignored")
	}
	if _, exists := opts.UnknownOptions["validoption"]; !exists {
		t.Error("ValidOption should have been stored in UnknownOptions")
	}
}

func TestSetFieldTracking(t *testing.T) {
	input := `
Host test
    User admin
    Port 2222
    Hostname test.example.com
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("test")

	if !opts.isSet("User") {
		t.Error("User should be marked as set")
	}
	if !opts.isSet("Port") {
		t.Error("Port should be marked as set")
	}
	if !opts.isSet("Hostname") {
		t.Error("Hostname should be marked as set")
	}
	if opts.isSet("Compression") {
		t.Error("Compression should not be marked as set")
	}
}

func TestListOptionsAccumulate(t *testing.T) {
	input := `
Host first
    IdentityFile ~/.ssh/id_rsa

Host *
    IdentityFile ~/.ssh/id_ed25519
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("first")

	if len(opts.IdentityFile) != 2 {
		t.Errorf("Expected 2 identity files (accumulated), got %d", len(opts.IdentityFile))
	}
}

func TestStringOptionsFirstWins(t *testing.T) {
	input := `
Host first
    Hostname first.example.com

Host *
    Hostname default.example.com
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("first")

	if opts.Hostname != "first.example.com" {
		t.Errorf("Hostname should be first.example.com (first wins), got %s", opts.Hostname)
	}
}

func TestMatchEvaluate_All(t *testing.T) {
	conds := parseMatchConditions("all")
	ctx := NewMatchContext("anyhost", "anyhost", "")
	result := evaluateMatchConditions(conds, ctx)
	if !result {
		t.Error("Match all should always return true")
	}
}

func TestMatchEvaluate_Host(t *testing.T) {
	conds := parseMatchConditions("host *.example.com")

	tests := []struct {
		hostname string
		want     bool
	}{
		{"www.example.com", true},
		{"mail.example.com", true},
		{"example.org", false},
		{"localhost", false},
	}

	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			ctx := NewMatchContext(tt.hostname, tt.hostname, "")
			result := evaluateMatchConditions(conds, ctx)
			if result != tt.want {
				t.Errorf("Match host for %q = %v, want %v", tt.hostname, result, tt.want)
			}
		})
	}
}

func TestMatchEvaluate_User(t *testing.T) {
	conds := parseMatchConditions("user admin,root")

	tests := []struct {
		user string
		want bool
	}{
		{"admin", true},
		{"root", true},
		{"guest", false},
	}

	for _, tt := range tests {
		t.Run(tt.user, func(t *testing.T) {
			ctx := NewMatchContext("server", "server", tt.user)
			result := evaluateMatchConditions(conds, ctx)
			if result != tt.want {
				t.Errorf("Match user for %q = %v, want %v", tt.user, result, tt.want)
			}
		})
	}
}

func TestMatchEvaluate_LocalUser(t *testing.T) {
	u, err := user.Current()
	if err != nil {
		t.Skip("Cannot get current user")
	}

	conds := parseMatchConditions("localuser " + u.Username)
	ctx := NewMatchContext("server", "server", "")
	ctx.LocalUser = u.Username
	result := evaluateMatchConditions(conds, ctx)
	if !result {
		t.Errorf("Match localuser for current user should be true")
	}
}

func TestMatchEvaluate_Negated(t *testing.T) {
	conds := parseMatchConditions("!host excluded.example.com")

	tests := []struct {
		hostname string
		want     bool
	}{
		{"allowed.example.com", true},
		{"excluded.example.com", false},
	}

	for _, tt := range tests {
		t.Run(tt.hostname, func(t *testing.T) {
			ctx := NewMatchContext(tt.hostname, tt.hostname, "")
			result := evaluateMatchConditions(conds, ctx)
			if result != tt.want {
				t.Errorf("Match !host for %q = %v, want %v", tt.hostname, result, tt.want)
			}
		})
	}
}

func TestMatchEvaluate_Canonical(t *testing.T) {
	conds := parseMatchConditions("canonical")

	ctx := NewMatchContext("host", "host", "")
	if evaluateMatchConditions(conds, ctx) {
		t.Error("canonical should be false when not canonical")
	}

	ctx.IsCanonical = true
	if !evaluateMatchConditions(conds, ctx) {
		t.Error("canonical should be true when canonical")
	}
}

func TestMatchEvaluate_Final(t *testing.T) {
	conds := parseMatchConditions("final")

	ctx := NewMatchContext("host", "host", "")
	if evaluateMatchConditions(conds, ctx) {
		t.Error("final should be false when not final")
	}

	ctx.IsFinal = true
	if !evaluateMatchConditions(conds, ctx) {
		t.Error("final should be true when final")
	}
}

func TestMatchContext_WithTags(t *testing.T) {
	ctx := NewMatchContext("server", "server", "admin")
	ctx = ctx.WithTags([]string{"production", "critical"})

	if len(ctx.Tags) != 2 {
		t.Errorf("Expected 2 tags, got %d", len(ctx.Tags))
	}
	if ctx.Tags[0] != "production" {
		t.Errorf("First tag should be 'production', got %q", ctx.Tags[0])
	}
}

func TestMatchTagged(t *testing.T) {
	conds := parseMatchConditions("tagged production, staging")

	tests := []struct {
		tags []string
		want bool
	}{
		{[]string{"production"}, true},
		{[]string{"staging"}, true},
		{[]string{"development"}, false},
		{[]string{}, false},
	}

	for _, tt := range tests {
		ctx := NewMatchContext("host", "host", "")
		ctx.Tags = tt.tags
		result := evaluateMatchConditions(conds, ctx)
		if result != tt.want {
			t.Errorf("Match tagged with tags %v = %v, want %v", tt.tags, result, tt.want)
		}
	}
}

func TestMatchExecWithTokens(t *testing.T) {
	input := `
Match exec "test %h = server.example.com"
    User specialuser
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts) != 1 {
		t.Fatalf("Expected 1 host block, got %d", len(config.Hosts))
	}

	host := config.Hosts[0]
	if !host.Config.IsMatchBlock {
		t.Error("Expected IsMatchBlock to be true")
	}

	if len(host.Config.MatchConditions) != 1 {
		t.Fatalf("Expected 1 condition, got %d", len(host.Config.MatchConditions))
	}

	cond := host.Config.MatchConditions[0]
	if cond.Type != "exec" {
		t.Errorf("Expected condition type 'exec', got %q", cond.Type)
	}
	if cond.Value != "test %h = server.example.com" {
		t.Errorf("Unexpected exec value: %q", cond.Value)
	}
}

func TestLocalNetworkParsing(t *testing.T) {
	conds := parseMatchConditions("localnetwork 192.168.0.0/16, 10.0.0.0/8")

	if len(conds) != 1 {
		t.Fatalf("Expected 1 condition, got %d", len(conds))
	}

	cond := conds[0]
	if cond.Type != "localnetwork" {
		t.Errorf("Expected type 'localnetwork', got %q", cond.Type)
	}
	if len(cond.Values) != 2 {
		t.Errorf("Expected 2 network values, got %d", len(cond.Values))
	}
}

func TestCheckLocalNetwork(t *testing.T) {
	tests := []struct {
		name     string
		networks []string
		want     bool
	}{
		{
			name:     "valid CIDR",
			networks: []string{"127.0.0.0/8"},
			want:     true,
		},
		{
			name:     "invalid network",
			networks: []string{"999.999.999.999/24"},
			want:     false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var localAddrs []net.Addr
			_, ipNet, _ := net.ParseCIDR("127.0.0.1/8")
			if ipNet != nil {
				localAddrs = append(localAddrs, &net.IPNet{IP: net.ParseIP("127.0.0.1"), Mask: ipNet.Mask})
			}

			result := checkLocalNetwork(tt.networks, localAddrs)
			if result != tt.want {
				t.Errorf("checkLocalNetwork(%v) = %v, want %v", tt.networks, result, tt.want)
			}
		})
	}
}

func TestTagDirective(t *testing.T) {
	input := `
Host server
    Tag production
    User admin
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetConfigForHost("server")

	if opts.Tag != "production" {
		t.Errorf("Expected Tag 'production', got %q", opts.Tag)
	}
	if opts.User != "admin" {
		t.Errorf("Expected User 'admin', got %q", opts.User)
	}
}

func TestCanonicalizeConfig(t *testing.T) {
	input := `Host server
    CanonicalizeHostname yes
    CanonicalDomains example.com corp.com
    CanonicalizeMaxDots 1
    User admin
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	opts := config.GetHostConfigCanonicalized("server", "testuser", nil)

	if opts.User != "admin" {
		t.Errorf("Expected User 'admin', got %q", opts.User)
	}
	if opts.CanonicalizeHostname != "yes" {
		t.Errorf("Expected CanonicalizeHostname 'yes', got %q", opts.CanonicalizeHostname)
	}
	if len(opts.CanonicalDomains) != 2 {
		t.Errorf("Expected 2 CanonicalDomains, got %d", len(opts.CanonicalDomains))
	}
}

func TestMultipleMatchConditions(t *testing.T) {
	input := `
Match host server user admin canonical
    User specialuser
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	if len(config.Hosts) != 1 {
		t.Fatalf("Expected 1 host block, got %d", len(config.Hosts))
	}

	host := config.Hosts[0]
	if len(host.Config.MatchConditions) != 3 {
		t.Errorf("Expected 3 conditions, got %d", len(host.Config.MatchConditions))
	}

	expectedTypes := []string{"host", "user", "canonical"}
	for i, expected := range expectedTypes {
		if host.Config.MatchConditions[i].Type != expected {
			t.Errorf("Condition %d: expected type %q, got %q", i, expected, host.Config.MatchConditions[i].Type)
		}
	}
}

func TestMatchContextAllFields(t *testing.T) {
	ctx := NewMatchContext("server.example.com", "server", "admin")
	ctx = ctx.WithCanonical(true)
	ctx = ctx.WithFinal(true)
	ctx = ctx.WithTags([]string{"production"})

	if ctx.Hostname != "server.example.com" {
		t.Errorf("Hostname = %q, want %q", ctx.Hostname, "server.example.com")
	}
	if ctx.OriginalHost != "server" {
		t.Errorf("OriginalHost = %q, want %q", ctx.OriginalHost, "server")
	}
	if ctx.RemoteUser != "admin" {
		t.Errorf("RemoteUser = %q, want %q", ctx.RemoteUser, "admin")
	}
	if !ctx.IsCanonical {
		t.Error("IsCanonical should be true")
	}
	if !ctx.IsFinal {
		t.Error("IsFinal should be true")
	}
	if len(ctx.Tags) != 1 || ctx.Tags[0] != "production" {
		t.Errorf("Tags = %v, want [production]", ctx.Tags)
	}
}

func TestGetHostConfigWithCtx(t *testing.T) {
	input := `
Host server
    User default

Match host server tagged production
    User productionuser
`
	config, err := ParseString(input)
	if err != nil {
		t.Fatalf("Parse failed: %v", err)
	}

	ctxNoTag := NewMatchContext("server", "server", "")
	optsNoTag := config.GetHostConfigWithCtx(ctxNoTag)
	if optsNoTag.User != "default" {
		t.Errorf("Without tag: User = %q, want %q", optsNoTag.User, "default")
	}

	ctxWithTag := NewMatchContext("server", "server", "")
	ctxWithTag.Tags = []string{"production"}
	optsWithTag := config.GetHostConfigWithCtx(ctxWithTag)
	if optsWithTag.User != "default" {
		t.Errorf("With tag: User = %q, want %q (Match tagged should not override first-match)", optsWithTag.User, "default")
	}
}
