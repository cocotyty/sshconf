package sshconf

import "strings"

type Tristate int

const (
	Unset Tristate = iota
	No
	Yes
)

func ParseTristate(s string) Tristate {
	s = lowerAndTrim(s)
	switch s {
	case "yes", "true", "1":
		return Yes
	case "no", "false", "0":
		return No
	default:
		return Unset
	}
}

func (t Tristate) Bool() bool {
	return t == Yes
}

func (t Tristate) IsSet() bool {
	return t != Unset
}

func (t Tristate) String() string {
	switch t {
	case Yes:
		return "yes"
	case No:
		return "no"
	default:
		return ""
	}
}

type Config struct {
	Hosts         []HostConfig
	GlobalOptions SSHOptions
}

type HostConfig struct {
	Pattern  string
	Patterns []Pattern
	Config   SSHOptions
}

type Pattern struct {
	Value   string
	Negated bool
}

type MatchCondition struct {
	Type          string
	Value         string
	Negated       bool
	Values        []string
	SubConditions []MatchCondition
}

type MatchBlock struct {
	Conditions []MatchCondition
	Config     SSHOptions
}

type MatchCriteria string

const (
	MatchCanonical    MatchCriteria = "canonical"
	MatchFinal        MatchCriteria = "final"
	MatchExec         MatchCriteria = "exec"
	MatchLocalNetwork MatchCriteria = "localnetwork"
	MatchHost         MatchCriteria = "host"
	MatchOriginalHost MatchCriteria = "originalhost"
	MatchTagged       MatchCriteria = "tagged"
	MatchUser         MatchCriteria = "user"
	MatchLocalUser    MatchCriteria = "localuser"
	MatchAll          MatchCriteria = "all"
)

type SSHOptions struct {
	setFields map[string]bool

	Hostname           string
	Port               int
	User               string
	AddressFamily      string
	BindAddress        string
	BindInterface      string
	ConnectTimeout     int
	ConnectionAttempts int

	PasswordAuthentication          Tristate
	PubkeyAuthentication            Tristate
	HostbasedAuthentication         Tristate
	GSSAPIAuthentication            Tristate
	KbdInteractiveAuthentication    Tristate
	ChallengeResponseAuthentication Tristate
	PreferredAuthentications        string
	IdentitiesOnly                  Tristate
	IdentityFile                    []string
	CertificateFile                 []string
	AddKeysToAgent                  string
	IdentityAgent                   string

	HostKeyAlgorithms     string
	HostKeyAlias          string
	StrictHostKeyChecking string
	UserKnownHostsFile    []string
	GlobalKnownHostsFile  []string
	CheckHostIP           Tristate
	HashKnownHosts        Tristate
	VerifyHostKeyDNS      string
	KnownHostsCommand     string

	ForwardAgent         string
	ForwardX11           Tristate
	ForwardX11Trusted    Tristate
	ForwardX11Timeout    string
	LocalForward         []string
	RemoteForward        []string
	DynamicForward       []string
	GatewayPorts         Tristate
	ExitOnForwardFailure Tristate
	ClearAllForwardings  Tristate

	ControlMaster  string
	ControlPath    string
	ControlPersist string

	ServerAliveInterval int
	ServerAliveCountMax int
	TCPKeepAlive        Tristate
	LogLevel            string
	LogVerbose          string
	Compression         Tristate
	BatchMode           Tristate
	RequestTTY          string
	RemoteCommand       string
	LocalCommand        string
	PermitLocalCommand  Tristate
	SendEnv             []string
	SetEnv              map[string]string
	SendEnvPatterns     []string

	ProxyCommand string
	ProxyJump    []string

	Ciphers                     string
	MACs                        string
	KexAlgorithms               string
	CASignatureAlgorithms       string
	HostbasedAcceptedAlgorithms string
	PubkeyAcceptedAlgorithms    string

	RekeyLimit string

	IdentityAgentEnv string

	UpdateHostKeys string

	Tunnel       string
	TunnelDevice string

	EscapeChar              string
	EnableEscapeCommandline Tristate

	CanonicalizeHostname        string
	CanonicalDomains            []string
	CanonicalizeMaxDots         int
	CanonicalizeFallbackLocal   Tristate
	CanonicalizePermittedCNAMEs []string

	Include []string

	IgnoreUnknown []string

	MatchConditions []MatchCondition
	IsMatchBlock    bool
	Tag             string

	UnknownOptions map[string][]string
}

func (opts *SSHOptions) markSet(field string) {
	if opts.setFields == nil {
		opts.setFields = make(map[string]bool)
	}
	opts.setFields[field] = true
}

func (opts *SSHOptions) isSet(field string) bool {
	if opts.setFields == nil {
		return false
	}
	return opts.setFields[field]
}

func lowerAndTrim(s string) string {
	return strings.ToLower(strings.TrimSpace(s))
}
