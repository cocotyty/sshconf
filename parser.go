package sshconf

import (
	"bufio"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

func Parse(r io.Reader) (*Config, error) {
	return parseWithContext(r, "", make(map[string]bool))
}

func ParseFile(filename string) (*Config, error) {
	return parseFileWithContext(filename, make(map[string]bool))
}

func ParseString(s string) (*Config, error) {
	return Parse(strings.NewReader(s))
}

func parseFileWithContext(filename string, visited map[string]bool) (*Config, error) {
	absPath, err := filepath.Abs(filename)
	if err != nil {
		return nil, fmt.Errorf("failed to resolve path %s: %w", filename, err)
	}

	if visited[absPath] {
		return nil, fmt.Errorf("circular include detected: %s", absPath)
	}
	visited[absPath] = true

	file, err := os.Open(absPath)
	if err != nil {
		return nil, fmt.Errorf("failed to open %s: %w", filename, err)
	}
	defer file.Close()

	baseDir := filepath.Dir(absPath)

	return parseWithContext(file, baseDir, visited)
}

type parseContext struct {
	config      *Config
	baseDir     string
	visited     map[string]bool
	currentHost *HostConfig
}

func parseWithContext(r io.Reader, baseDir string, visited map[string]bool) (*Config, error) {
	scanner := bufio.NewScanner(r)
	ctx := &parseContext{
		config:  &Config{Hosts: []HostConfig{}},
		baseDir: baseDir,
		visited: visited,
	}

	for scanner.Scan() {
		line := scanner.Text()
		line = strings.TrimSpace(line)

		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		key, value, err := parseLine(line)
		if err != nil {
			return nil, fmt.Errorf("parse error: %w", err)
		}

		key = strings.ToLower(key)

		if err := ctx.handleLine(key, value); err != nil {
			return nil, err
		}
	}

	if err := scanner.Err(); err != nil {
		return nil, fmt.Errorf("read error: %w", err)
	}

	return ctx.config, nil
}

func (ctx *parseContext) handleLine(key, value string) error {
	switch key {
	case "host":
		host := HostConfig{
			Pattern: value,
			Config:  SSHOptions{Port: 0},
		}
		host.Patterns = parsePatterns(value)
		ctx.config.Hosts = append(ctx.config.Hosts, host)
		ctx.currentHost = &ctx.config.Hosts[len(ctx.config.Hosts)-1]

	case "match":
		host := HostConfig{
			Pattern: "match:" + value,
			Config: SSHOptions{
				Port:            0,
				IsMatchBlock:    true,
				MatchConditions: parseMatchConditions(value),
			},
		}
		ctx.config.Hosts = append(ctx.config.Hosts, host)
		ctx.currentHost = &ctx.config.Hosts[len(ctx.config.Hosts)-1]

	case "include":
		if ctx.baseDir == "" {
			if ctx.currentHost != nil {
				ctx.currentHost.Config.Include = append(ctx.currentHost.Config.Include, value)
			}
			return nil
		}

		if ctx.currentHost != nil {
			ctx.handleIncludeInBlock(value)
		} else {
			ctx.handleInclude(value)
		}

	default:
		if ctx.currentHost == nil {
			// Global option (before any Host block)
			if err := setOption(&ctx.config.GlobalOptions, key, value); err != nil {
				return fmt.Errorf("error setting global option '%s': %w", key, err)
			}
		} else {
			if err := setOption(&ctx.currentHost.Config, key, value); err != nil {
				return fmt.Errorf("error setting option '%s': %w", key, err)
			}
		}
	}
	return nil
}

func (ctx *parseContext) handleIncludeInBlock(pattern string) {
	pattern = expandPath(pattern)
	paths, err := resolveIncludePath(pattern, ctx.baseDir)
	if err != nil {
		return
	}

	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil || info.IsDir() {
			continue
		}

		includedConfig, err := parseFileWithContext(path, ctx.visited)
		if err != nil {
			continue
		}

		for _, includedHost := range includedConfig.Hosts {
			newHost := HostConfig{
				Pattern:  includedHost.Pattern,
				Patterns: includedHost.Patterns,
				Config:   includedHost.Config,
			}
			if ctx.currentHost.Config.IsMatchBlock {
				newHost.Config.IsMatchBlock = true
				if len(newHost.Config.MatchConditions) == 0 {
					newHost.Config.MatchConditions = ctx.currentHost.Config.MatchConditions
				}
			}
			ctx.config.Hosts = append(ctx.config.Hosts, newHost)
		}
	}
}

func (ctx *parseContext) handleInclude(pattern string) error {
	pattern = expandPath(pattern)

	paths, err := resolveIncludePath(pattern, ctx.baseDir)
	if err != nil {
		return err
	}

	for _, path := range paths {
		info, err := os.Stat(path)
		if err != nil {
			continue
		}
		if info.IsDir() {
			continue
		}

		includedConfig, err := parseFileWithContext(path, ctx.visited)
		if err != nil {
			continue
		}

		ctx.config.Hosts = append(ctx.config.Hosts, includedConfig.Hosts...)
	}

	return nil
}

func resolveIncludePath(pattern, baseDir string) ([]string, error) {
	pattern = expandPath(pattern)

	if filepath.IsAbs(pattern) {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			return nil, fmt.Errorf("invalid glob pattern %s: %w", pattern, err)
		}
		return matches, nil
	}

	fullPattern := filepath.Join(baseDir, pattern)
	matches, err := filepath.Glob(fullPattern)
	if err != nil {
		return nil, fmt.Errorf("invalid glob pattern %s: %w", pattern, err)
	}

	return matches, nil
}

func parseLine(line string) (key, value string, err error) {
	if idx := strings.Index(line, "="); idx > 0 {
		before := strings.TrimSpace(line[:idx])
		after := strings.TrimSpace(line[idx+1:])

		if !strings.Contains(before, " ") {
			return before, unquote(after), nil
		}
	}

	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", "", fmt.Errorf("invalid line: %s", line)
	}

	key = fields[0]
	value = unquote(strings.Join(fields[1:], " "))
	return key, value, nil
}

func unquote(s string) string {
	if len(s) >= 2 && s[0] == '"' && s[len(s)-1] == '"' {
		return s[1 : len(s)-1]
	}
	return s
}

func parsePatterns(patternStr string) []Pattern {
	parts := strings.Fields(patternStr)
	patterns := make([]Pattern, 0, len(parts))

	for _, part := range parts {
		if strings.HasPrefix(part, "!") {
			patterns = append(patterns, Pattern{
				Value:   part[1:],
				Negated: true,
			})
		} else {
			patterns = append(patterns, Pattern{
				Value:   part,
				Negated: false,
			})
		}
	}

	return patterns
}

func shouldIgnoreUnknown(opts *SSHOptions, key string) bool {
	keyLower := strings.ToLower(key)
	for _, pattern := range opts.IgnoreUnknown {
		patternLower := strings.ToLower(pattern)
		if matchPattern(patternLower, keyLower) {
			return true
		}
	}
	return false
}

func parseMatchConditions(value string) []MatchCondition {
	var conditions []MatchCondition
	fields := tokenizeMatchCriteria(value)

	knownCriteria := map[string]bool{
		"canonical":    true,
		"final":        true,
		"exec":         true,
		"localnetwork": true,
		"host":         true,
		"originalhost": true,
		"tagged":       true,
		"user":         true,
		"localuser":    true,
		"all":          true,
	}

	for i := 0; i < len(fields); {
		cond := MatchCondition{}
		criteria := strings.ToLower(fields[i])
		negated := false

		if strings.HasPrefix(criteria, "!") {
			negated = true
			criteria = criteria[1:]
		}

		cond.Type = criteria
		cond.Negated = negated

		switch MatchCriteria(criteria) {
		case MatchCanonical, MatchFinal, MatchAll:
			cond.Value = ""
			i++
		case MatchExec:
			if i+1 < len(fields) {
				cond.Value = fields[i+1]
				i += 2
			} else {
				i++
			}
		case MatchLocalNetwork:
			if i+1 < len(fields) {
				var values []string
				j := i + 1
				for j < len(fields) {
					if knownCriteria[strings.ToLower(strings.TrimPrefix(fields[j], "!"))] {
						break
					}
					values = append(values, strings.Split(fields[j], ",")...)
					j++
				}
				for idx, v := range values {
					values[idx] = strings.TrimSpace(v)
				}
				var cleaned []string
				for _, v := range values {
					if v != "" {
						cleaned = append(cleaned, v)
					}
				}
				cond.Values = cleaned
				i = j
			} else {
				i++
			}
		case MatchHost, MatchOriginalHost, MatchTagged, MatchUser, MatchLocalUser:
			if i+1 < len(fields) {
				var values []string
				j := i + 1
				for j < len(fields) {
					if knownCriteria[strings.ToLower(strings.TrimPrefix(fields[j], "!"))] {
						break
					}
					values = append(values, strings.Split(fields[j], ",")...)
					j++
				}
				for idx, v := range values {
					values[idx] = strings.TrimSpace(v)
				}
				var cleaned []string
				for _, v := range values {
					if v != "" {
						cleaned = append(cleaned, v)
					}
				}
				cond.Values = cleaned
				i = j
			} else {
				i++
			}
		default:
			i++
		}

		conditions = append(conditions, cond)
	}

	return conditions
}

func tokenizeMatchCriteria(s string) []string {
	var tokens []string
	var current strings.Builder
	inQuotes := false

	for _, r := range s {
		switch r {
		case '"':
			inQuotes = !inQuotes
		case ' ', '\t':
			if inQuotes {
				current.WriteRune(r)
			} else if current.Len() > 0 {
				tokens = append(tokens, current.String())
				current.Reset()
			}
		default:
			current.WriteRune(r)
		}
	}

	if current.Len() > 0 {
		tokens = append(tokens, current.String())
	}

	return tokens
}

func setOption(opts *SSHOptions, key, value string) error {
	if key == "ignoreunknown" {
		parts := strings.Split(value, ",")
		for _, p := range parts {
			p = strings.TrimSpace(p)
			if p != "" {
				opts.IgnoreUnknown = append(opts.IgnoreUnknown, p)
			}
		}
		return nil
	}

	switch key {
	case "hostname":
		opts.Hostname = value
		opts.markSet("Hostname")
	case "port":
		port, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid port: %s", value)
		}
		opts.Port = port
		opts.markSet("Port")
	case "user":
		opts.User = value
		opts.markSet("User")
	case "addressfamily":
		opts.AddressFamily = value
		opts.markSet("AddressFamily")
	case "bindaddress":
		opts.BindAddress = value
		opts.markSet("BindAddress")
	case "bindinterface":
		opts.BindInterface = value
		opts.markSet("BindInterface")
	case "connecttimeout":
		timeout, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid connecttimeout: %s", value)
		}
		opts.ConnectTimeout = timeout
		opts.markSet("ConnectTimeout")
	case "connectionattempts":
		attempts, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid connectionattempts: %s", value)
		}
		opts.ConnectionAttempts = attempts
		opts.markSet("ConnectionAttempts")
	case "identityfile":
		opts.IdentityFile = append(opts.IdentityFile, value)
	case "certificatefile":
		opts.CertificateFile = append(opts.CertificateFile, value)
	case "userknownhostsfile":
		opts.UserKnownHostsFile = append(opts.UserKnownHostsFile, value)
	case "globalknownhostsfile":
		opts.GlobalKnownHostsFile = append(opts.GlobalKnownHostsFile, value)
	case "localforward":
		opts.LocalForward = append(opts.LocalForward, value)
	case "remoteforward":
		opts.RemoteForward = append(opts.RemoteForward, value)
	case "dynamicforward":
		opts.DynamicForward = append(opts.DynamicForward, value)
	case "sendenv":
		opts.SendEnv = append(opts.SendEnv, value)
	case "setenv":
		parts := strings.SplitN(value, "=", 2)
		if len(parts) == 2 {
			if opts.SetEnv == nil {
				opts.SetEnv = make(map[string]string)
			}
			opts.SetEnv[parts[0]] = parts[1]
		}
	case "loglevel":
		opts.LogLevel = value
		opts.markSet("LogLevel")
	case "stricthostkeychecking":
		opts.StrictHostKeyChecking = value
		opts.markSet("StrictHostKeyChecking")
	case "proxycommand":
		opts.ProxyCommand = value
		opts.markSet("ProxyCommand")
	case "proxyjump":
		opts.ProxyJump = append(opts.ProxyJump, strings.Split(value, ",")...)
	case "controlmaster":
		opts.ControlMaster = value
		opts.markSet("ControlMaster")
	case "controlpath":
		opts.ControlPath = value
		opts.markSet("ControlPath")
	case "controlpersist":
		opts.ControlPersist = value
		opts.markSet("ControlPersist")
	case "compression":
		opts.Compression = ParseTristate(value)
		opts.markSet("Compression")
	case "forwardx11":
		opts.ForwardX11 = ParseTristate(value)
		opts.markSet("ForwardX11")
	case "forwardagent":
		opts.ForwardAgent = value
		opts.markSet("ForwardAgent")
	case "forwardx11trusted":
		opts.ForwardX11Trusted = ParseTristate(value)
		opts.markSet("ForwardX11Trusted")
	case "forwardx11timeout":
		opts.ForwardX11Timeout = value
		opts.markSet("ForwardX11Timeout")
	case "gatewayports":
		opts.GatewayPorts = ParseTristate(value)
		opts.markSet("GatewayPorts")
	case "exitonforwardfailure":
		opts.ExitOnForwardFailure = ParseTristate(value)
		opts.markSet("ExitOnForwardFailure")
	case "clearallforwardings":
		opts.ClearAllForwardings = ParseTristate(value)
		opts.markSet("ClearAllForwardings")
	case "passwordauthentication":
		opts.PasswordAuthentication = ParseTristate(value)
		opts.markSet("PasswordAuthentication")
	case "pubkeyauthentication":
		opts.PubkeyAuthentication = ParseTristate(value)
		opts.markSet("PubkeyAuthentication")
	case "hostbasedauthentication":
		opts.HostbasedAuthentication = ParseTristate(value)
		opts.markSet("HostbasedAuthentication")
	case "gssapiauthentication":
		opts.GSSAPIAuthentication = ParseTristate(value)
		opts.markSet("GSSAPIAuthentication")
	case "kbdinteractiveauthentication":
		opts.KbdInteractiveAuthentication = ParseTristate(value)
		opts.markSet("KbdInteractiveAuthentication")
	case "challengeresponseauthentication":
		opts.ChallengeResponseAuthentication = ParseTristate(value)
		opts.markSet("ChallengeResponseAuthentication")
	case "identitiesonly":
		opts.IdentitiesOnly = ParseTristate(value)
		opts.markSet("IdentitiesOnly")
	case "addkeystoagent":
		opts.AddKeysToAgent = value
		opts.markSet("AddKeysToAgent")
	case "identityagent":
		opts.IdentityAgent = value
		opts.markSet("IdentityAgent")
	case "hostkeyalgorithms":
		opts.HostKeyAlgorithms = value
		opts.markSet("HostKeyAlgorithms")
	case "hostkeyalias":
		opts.HostKeyAlias = value
		opts.markSet("HostKeyAlias")
	case "checkhostip":
		opts.CheckHostIP = ParseTristate(value)
		opts.markSet("CheckHostIP")
	case "hashknownhosts":
		opts.HashKnownHosts = ParseTristate(value)
		opts.markSet("HashKnownHosts")
	case "verifyhostkeydns":
		opts.VerifyHostKeyDNS = value
		opts.markSet("VerifyHostKeyDNS")
	case "knownhostscommand":
		opts.KnownHostsCommand = value
		opts.markSet("KnownHostsCommand")
	case "serveraliveinterval":
		val, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid serveraliveinterval: %s", value)
		}
		opts.ServerAliveInterval = val
		opts.markSet("ServerAliveInterval")
	case "serveralivecountmax":
		val, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid serveralivecountmax: %s", value)
		}
		opts.ServerAliveCountMax = val
		opts.markSet("ServerAliveCountMax")
	case "tcpkeepalive":
		opts.TCPKeepAlive = ParseTristate(value)
		opts.markSet("TCPKeepAlive")
	case "logverbose":
		opts.LogVerbose = value
		opts.markSet("LogVerbose")
	case "batchmode":
		opts.BatchMode = ParseTristate(value)
		opts.markSet("BatchMode")
	case "requesttty":
		opts.RequestTTY = value
		opts.markSet("RequestTTY")
	case "remotecommand":
		opts.RemoteCommand = value
		opts.markSet("RemoteCommand")
	case "localcommand":
		opts.LocalCommand = value
		opts.markSet("LocalCommand")
	case "permitlocalcommand":
		opts.PermitLocalCommand = ParseTristate(value)
		opts.markSet("PermitLocalCommand")
	case "ciphers":
		opts.Ciphers = value
		opts.markSet("Ciphers")
	case "macs":
		opts.MACs = value
		opts.markSet("MACs")
	case "kexalgorithms":
		opts.KexAlgorithms = value
		opts.markSet("KexAlgorithms")
	case "casignaturealgorithms":
		opts.CASignatureAlgorithms = value
		opts.markSet("CASignatureAlgorithms")
	case "hostbasedacceptedalgorithms":
		opts.HostbasedAcceptedAlgorithms = value
		opts.markSet("HostbasedAcceptedAlgorithms")
	case "pubkeyacceptedalgorithms":
		opts.PubkeyAcceptedAlgorithms = value
		opts.markSet("PubkeyAcceptedAlgorithms")
	case "rekeylimit":
		opts.RekeyLimit = value
		opts.markSet("RekeyLimit")
	case "updatehostkeys":
		opts.UpdateHostKeys = value
		opts.markSet("UpdateHostKeys")
	case "tunnel":
		opts.Tunnel = value
		opts.markSet("Tunnel")
	case "tunneldevice":
		opts.TunnelDevice = value
		opts.markSet("TunnelDevice")
	case "escapechar":
		opts.EscapeChar = value
		opts.markSet("EscapeChar")
	case "enableescapecommandline":
		opts.EnableEscapeCommandline = ParseTristate(value)
		opts.markSet("EnableEscapeCommandline")
	case "canonicalizehostname":
		opts.CanonicalizeHostname = value
		opts.markSet("CanonicalizeHostname")
	case "canonicaldomains":
		opts.CanonicalDomains = strings.Fields(value)
		opts.markSet("CanonicalDomains")
	case "canonicalizemaxdots":
		val, err := strconv.Atoi(value)
		if err != nil {
			return fmt.Errorf("invalid canonicalizemaxdots: %s", value)
		}
		opts.CanonicalizeMaxDots = val
		opts.markSet("CanonicalizeMaxDots")
	case "canonicalizefallbacklocal":
		opts.CanonicalizeFallbackLocal = ParseTristate(value)
		opts.markSet("CanonicalizeFallbackLocal")
	case "canonicalizepermittedcnames":
		opts.CanonicalizePermittedCNAMEs = strings.Fields(value)
		opts.markSet("CanonicalizePermittedCNAMEs")
	case "preferredauthentications":
		opts.PreferredAuthentications = value
		opts.markSet("PreferredAuthentications")
	case "include":
		opts.Include = append(opts.Include, value)
	case "tag":
		opts.Tag = value
		opts.markSet("Tag")
	default:
		if !shouldIgnoreUnknown(opts, key) {
			if opts.UnknownOptions == nil {
				opts.UnknownOptions = make(map[string][]string)
			}
			opts.UnknownOptions[key] = append(opts.UnknownOptions[key], value)
		}
	}
	return nil
}
