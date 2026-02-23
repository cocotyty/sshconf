package sshconf

import (
	"bytes"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strings"
)

type MatchContext struct {
	Hostname     string
	OriginalHost string
	RemoteUser   string
	LocalUser    string
	IsCanonical  bool
	IsFinal      bool
	Tags         []string
	LocalAddrs   []net.Addr
}

func NewMatchContext(hostname, originalHost, remoteUser string) *MatchContext {
	localUser := ""
	if u, err := user.Current(); err == nil {
		localUser = u.Username
	}

	var localAddrs []net.Addr
	if interfaces, err := net.Interfaces(); err == nil {
		for _, iface := range interfaces {
			if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
				continue
			}
			addrs, err := iface.Addrs()
			if err != nil {
				continue
			}
			localAddrs = append(localAddrs, addrs...)
		}
	}

	return &MatchContext{
		Hostname:     hostname,
		OriginalHost: originalHost,
		RemoteUser:   remoteUser,
		LocalUser:    localUser,
		IsCanonical:  false,
		IsFinal:      false,
		Tags:         []string{},
		LocalAddrs:   localAddrs,
	}
}

func (ctx *MatchContext) WithTags(tags []string) *MatchContext {
	ctx.Tags = tags
	return ctx
}

func (ctx *MatchContext) WithCanonical(isCanonical bool) *MatchContext {
	ctx.IsCanonical = isCanonical
	return ctx
}

func (ctx *MatchContext) WithFinal(isFinal bool) *MatchContext {
	ctx.IsFinal = isFinal
	return ctx
}

func (hc *HostConfig) Matches(hostname string) bool {
	if len(hc.Patterns) == 0 {
		return false
	}

	positiveMatch := false

	for _, pattern := range hc.Patterns {
		if pattern.Negated {
			if matchPattern(pattern.Value, hostname) {
				return false
			}
		} else {
			if matchPattern(pattern.Value, hostname) {
				positiveMatch = true
			}
		}
	}

	return positiveMatch
}

func (hc *HostConfig) MatchesWithContext(hostname, originalHost, remoteUser, localUser string, isCanonical, isFinal bool) bool {
	ctx := NewMatchContext(hostname, originalHost, remoteUser)
	ctx.LocalUser = localUser
	ctx.IsCanonical = isCanonical
	ctx.IsFinal = isFinal
	return hc.MatchesWithCtx(ctx)
}

func (hc *HostConfig) MatchesWithCtx(ctx *MatchContext) bool {
	if hc.Config.IsMatchBlock {
		return evaluateMatchConditions(hc.Config.MatchConditions, ctx)
	}
	return hc.Matches(ctx.Hostname)
}

func evaluateMatchConditions(conditions []MatchCondition, ctx *MatchContext) bool {
	if len(conditions) == 0 {
		return false
	}
	for _, cond := range conditions {
		result := evaluateSingleCondition(cond, ctx)
		if cond.Negated {
			result = !result
		}
		if !result {
			return false
		}
	}
	return true
}

func evaluateSingleCondition(cond MatchCondition, ctx *MatchContext) bool {
	switch MatchCriteria(cond.Type) {
	case MatchAll:
		return true
	case MatchCanonical:
		return ctx.IsCanonical
	case MatchFinal:
		return ctx.IsFinal
	case MatchHost:
		for _, pattern := range cond.Values {
			if matchPattern(pattern, ctx.Hostname) {
				return true
			}
		}
		return false
	case MatchOriginalHost:
		for _, pattern := range cond.Values {
			if matchPattern(pattern, ctx.OriginalHost) {
				return true
			}
		}
		return false
	case MatchUser:
		for _, pattern := range cond.Values {
			if matchPattern(pattern, ctx.RemoteUser) {
				return true
			}
		}
		return false
	case MatchLocalUser:
		for _, pattern := range cond.Values {
			if matchPattern(pattern, ctx.LocalUser) {
				return true
			}
		}
		return false
	case MatchExec:
		return evaluateExecCondition(cond.Value, ctx)
	case MatchLocalNetwork:
		return checkLocalNetwork(cond.Values, ctx.LocalAddrs)
	case MatchTagged:
		return evaluateTagged(cond.Values, ctx.Tags)
	default:
		return false
	}
}

func evaluateExecCondition(command string, ctx *MatchContext) bool {
	if command == "" {
		return false
	}

	expandedCmd := expandMatchTokens(command, ctx)

	cmd := exec.Command("sh", "-c", expandedCmd)

	env := os.Environ()
	env = append(env,
		"SSH_MATCH_HOSTNAME="+ctx.Hostname,
		"SSH_MATCH_ORIGINALHOSTNAME="+ctx.OriginalHost,
		"SSH_MATCH_USER="+ctx.RemoteUser,
		"SSH_MATCH_LOCALUSER="+ctx.LocalUser,
	)
	cmd.Env = env

	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	err := cmd.Run()
	return err == nil
}

func expandMatchTokens(s string, ctx *MatchContext) string {
	opts := &SSHOptions{
		Hostname: ctx.Hostname,
		User:     ctx.RemoteUser,
	}
	return expandTokens(s, opts)
}

func checkLocalNetwork(networks []string, localAddrs []net.Addr) bool {
	for _, networkStr := range networks {
		_, ipNet, err := net.ParseCIDR(networkStr)
		if err != nil {
			if ip := net.ParseIP(networkStr); ip != nil {
				if ip.To4() != nil {
					_, ipNet, _ = net.ParseCIDR(ip.String() + "/32")
				} else {
					_, ipNet, _ = net.ParseCIDR(ip.String() + "/128")
				}
			}
			if ipNet == nil {
				continue
			}
		}

		for _, addr := range localAddrs {
			var ip net.IP
			switch v := addr.(type) {
			case *net.IPNet:
				ip = v.IP
			case *net.IPAddr:
				ip = v.IP
			}

			if ip != nil && ipNet.Contains(ip) {
				return true
			}
		}
	}
	return false
}

func evaluateTagged(patterns []string, tags []string) bool {
	for _, pattern := range patterns {
		for _, tag := range tags {
			if matchPattern(pattern, tag) {
				return true
			}
		}
	}
	return false
}

func matchPattern(pattern, hostname string) bool {
	if pattern == "" {
		return hostname == ""
	}
	if hostname == "" {
		return pattern == "*"
	}

	m, n := len(pattern), len(hostname)
	dp := make([][]bool, m+1)
	for i := range dp {
		dp[i] = make([]bool, n+1)
	}

	dp[0][0] = true

	for i := 1; i <= m; i++ {
		if pattern[i-1] == '*' {
			dp[i][0] = dp[i-1][0]
		}
	}

	for i := 1; i <= m; i++ {
		for j := 1; j <= n; j++ {
			switch pattern[i-1] {
			case '*':
				dp[i][j] = dp[i-1][j] || dp[i][j-1] || dp[i-1][j-1]
			case '?':
				dp[i][j] = dp[i-1][j-1]
			default:
				dp[i][j] = dp[i-1][j-1] && pattern[i-1] == hostname[j-1]
			}
		}
	}

	return dp[m][n]
}

func (c *Config) GetConfigForHost(hostname string) SSHOptions {
	ctx := NewMatchContext(hostname, hostname, "")
	return c.GetConfigForHostWithCtx(ctx)
}

func (c *Config) GetConfigForHostWithCtx(ctx *MatchContext) SSHOptions {
	var result SSHOptions

	for _, host := range c.Hosts {
		if host.MatchesWithCtx(ctx) {
			mergeOptions(&result, &host.Config)
		}
	}

	return result
}

func (c *Config) GetConfigForHostWithContext(hostname, originalHost, remoteUser, localUser string, isCanonical, isFinal bool) SSHOptions {
	ctx := NewMatchContext(hostname, originalHost, remoteUser)
	ctx.LocalUser = localUser
	ctx.IsCanonical = isCanonical
	ctx.IsFinal = isFinal
	return c.GetConfigForHostWithCtx(ctx)
}

func mergeOptions(dest, src *SSHOptions) {
	if !dest.isSet("Hostname") && src.isSet("Hostname") {
		dest.Hostname = src.Hostname
		dest.markSet("Hostname")
	}
	if !dest.isSet("Port") && src.isSet("Port") {
		dest.Port = src.Port
		dest.markSet("Port")
	}
	if !dest.isSet("User") && src.isSet("User") {
		dest.User = src.User
		dest.markSet("User")
	}
	if !dest.isSet("AddressFamily") && src.isSet("AddressFamily") {
		dest.AddressFamily = src.AddressFamily
		dest.markSet("AddressFamily")
	}
	if !dest.isSet("BindAddress") && src.isSet("BindAddress") {
		dest.BindAddress = src.BindAddress
		dest.markSet("BindAddress")
	}
	if !dest.isSet("BindInterface") && src.isSet("BindInterface") {
		dest.BindInterface = src.BindInterface
		dest.markSet("BindInterface")
	}
	if !dest.isSet("ConnectTimeout") && src.isSet("ConnectTimeout") {
		dest.ConnectTimeout = src.ConnectTimeout
		dest.markSet("ConnectTimeout")
	}
	if !dest.isSet("ConnectionAttempts") && src.isSet("ConnectionAttempts") {
		dest.ConnectionAttempts = src.ConnectionAttempts
		dest.markSet("ConnectionAttempts")
	}

	dest.IdentityFile = append(dest.IdentityFile, src.IdentityFile...)
	dest.CertificateFile = append(dest.CertificateFile, src.CertificateFile...)
	dest.UserKnownHostsFile = append(dest.UserKnownHostsFile, src.UserKnownHostsFile...)
	dest.GlobalKnownHostsFile = append(dest.GlobalKnownHostsFile, src.GlobalKnownHostsFile...)
	dest.LocalForward = append(dest.LocalForward, src.LocalForward...)
	dest.RemoteForward = append(dest.RemoteForward, src.RemoteForward...)
	dest.DynamicForward = append(dest.DynamicForward, src.DynamicForward...)
	dest.ProxyJump = append(dest.ProxyJump, src.ProxyJump...)
	dest.CanonicalDomains = append(dest.CanonicalDomains, src.CanonicalDomains...)
	dest.CanonicalizePermittedCNAMEs = append(dest.CanonicalizePermittedCNAMEs, src.CanonicalizePermittedCNAMEs...)

	if !dest.isSet("PasswordAuthentication") && src.PasswordAuthentication.IsSet() {
		dest.PasswordAuthentication = src.PasswordAuthentication
		dest.markSet("PasswordAuthentication")
	}
	if !dest.isSet("PubkeyAuthentication") && src.PubkeyAuthentication.IsSet() {
		dest.PubkeyAuthentication = src.PubkeyAuthentication
		dest.markSet("PubkeyAuthentication")
	}
	if !dest.isSet("HostbasedAuthentication") && src.HostbasedAuthentication.IsSet() {
		dest.HostbasedAuthentication = src.HostbasedAuthentication
		dest.markSet("HostbasedAuthentication")
	}
	if !dest.isSet("GSSAPIAuthentication") && src.GSSAPIAuthentication.IsSet() {
		dest.GSSAPIAuthentication = src.GSSAPIAuthentication
		dest.markSet("GSSAPIAuthentication")
	}
	if !dest.isSet("KbdInteractiveAuthentication") && src.KbdInteractiveAuthentication.IsSet() {
		dest.KbdInteractiveAuthentication = src.KbdInteractiveAuthentication
		dest.markSet("KbdInteractiveAuthentication")
	}
	if !dest.isSet("ChallengeResponseAuthentication") && src.ChallengeResponseAuthentication.IsSet() {
		dest.ChallengeResponseAuthentication = src.ChallengeResponseAuthentication
		dest.markSet("ChallengeResponseAuthentication")
	}
	if !dest.isSet("PreferredAuthentications") && src.isSet("PreferredAuthentications") {
		dest.PreferredAuthentications = src.PreferredAuthentications
		dest.markSet("PreferredAuthentications")
	}
	if !dest.isSet("IdentitiesOnly") && src.IdentitiesOnly.IsSet() {
		dest.IdentitiesOnly = src.IdentitiesOnly
		dest.markSet("IdentitiesOnly")
	}
	if !dest.isSet("AddKeysToAgent") && src.isSet("AddKeysToAgent") {
		dest.AddKeysToAgent = src.AddKeysToAgent
		dest.markSet("AddKeysToAgent")
	}
	if !dest.isSet("IdentityAgent") && src.isSet("IdentityAgent") {
		dest.IdentityAgent = src.IdentityAgent
		dest.markSet("IdentityAgent")
	}
	if !dest.isSet("HostKeyAlgorithms") && src.isSet("HostKeyAlgorithms") {
		dest.HostKeyAlgorithms = src.HostKeyAlgorithms
		dest.markSet("HostKeyAlgorithms")
	}
	if !dest.isSet("HostKeyAlias") && src.isSet("HostKeyAlias") {
		dest.HostKeyAlias = src.HostKeyAlias
		dest.markSet("HostKeyAlias")
	}
	if !dest.isSet("StrictHostKeyChecking") && src.isSet("StrictHostKeyChecking") {
		dest.StrictHostKeyChecking = src.StrictHostKeyChecking
		dest.markSet("StrictHostKeyChecking")
	}
	if !dest.isSet("CheckHostIP") && src.CheckHostIP.IsSet() {
		dest.CheckHostIP = src.CheckHostIP
		dest.markSet("CheckHostIP")
	}
	if !dest.isSet("HashKnownHosts") && src.HashKnownHosts.IsSet() {
		dest.HashKnownHosts = src.HashKnownHosts
		dest.markSet("HashKnownHosts")
	}
	if !dest.isSet("VerifyHostKeyDNS") && src.isSet("VerifyHostKeyDNS") {
		dest.VerifyHostKeyDNS = src.VerifyHostKeyDNS
		dest.markSet("VerifyHostKeyDNS")
	}
	if !dest.isSet("KnownHostsCommand") && src.isSet("KnownHostsCommand") {
		dest.KnownHostsCommand = src.KnownHostsCommand
		dest.markSet("KnownHostsCommand")
	}
	if !dest.isSet("ForwardAgent") && src.isSet("ForwardAgent") {
		dest.ForwardAgent = src.ForwardAgent
		dest.markSet("ForwardAgent")
	}
	if !dest.isSet("ForwardX11") && src.ForwardX11.IsSet() {
		dest.ForwardX11 = src.ForwardX11
		dest.markSet("ForwardX11")
	}
	if !dest.isSet("ForwardX11Trusted") && src.ForwardX11Trusted.IsSet() {
		dest.ForwardX11Trusted = src.ForwardX11Trusted
		dest.markSet("ForwardX11Trusted")
	}
	if !dest.isSet("ForwardX11Timeout") && src.isSet("ForwardX11Timeout") {
		dest.ForwardX11Timeout = src.ForwardX11Timeout
		dest.markSet("ForwardX11Timeout")
	}
	if !dest.isSet("GatewayPorts") && src.GatewayPorts.IsSet() {
		dest.GatewayPorts = src.GatewayPorts
		dest.markSet("GatewayPorts")
	}
	if !dest.isSet("ExitOnForwardFailure") && src.ExitOnForwardFailure.IsSet() {
		dest.ExitOnForwardFailure = src.ExitOnForwardFailure
		dest.markSet("ExitOnForwardFailure")
	}
	if !dest.isSet("ClearAllForwardings") && src.ClearAllForwardings.IsSet() {
		dest.ClearAllForwardings = src.ClearAllForwardings
		dest.markSet("ClearAllForwardings")
	}
	if !dest.isSet("ControlMaster") && src.isSet("ControlMaster") {
		dest.ControlMaster = src.ControlMaster
		dest.markSet("ControlMaster")
	}
	if !dest.isSet("ControlPath") && src.isSet("ControlPath") {
		dest.ControlPath = src.ControlPath
		dest.markSet("ControlPath")
	}
	if !dest.isSet("ControlPersist") && src.isSet("ControlPersist") {
		dest.ControlPersist = src.ControlPersist
		dest.markSet("ControlPersist")
	}
	if !dest.isSet("ServerAliveInterval") && src.isSet("ServerAliveInterval") {
		dest.ServerAliveInterval = src.ServerAliveInterval
		dest.markSet("ServerAliveInterval")
	}
	if !dest.isSet("ServerAliveCountMax") && src.isSet("ServerAliveCountMax") {
		dest.ServerAliveCountMax = src.ServerAliveCountMax
		dest.markSet("ServerAliveCountMax")
	}
	if !dest.isSet("TCPKeepAlive") && src.TCPKeepAlive.IsSet() {
		dest.TCPKeepAlive = src.TCPKeepAlive
		dest.markSet("TCPKeepAlive")
	}
	if !dest.isSet("LogLevel") && src.isSet("LogLevel") {
		dest.LogLevel = src.LogLevel
		dest.markSet("LogLevel")
	}
	if !dest.isSet("LogVerbose") && src.isSet("LogVerbose") {
		dest.LogVerbose = src.LogVerbose
		dest.markSet("LogVerbose")
	}
	if !dest.isSet("Compression") && src.Compression.IsSet() {
		dest.Compression = src.Compression
		dest.markSet("Compression")
	}
	if !dest.isSet("BatchMode") && src.BatchMode.IsSet() {
		dest.BatchMode = src.BatchMode
		dest.markSet("BatchMode")
	}
	if !dest.isSet("RequestTTY") && src.isSet("RequestTTY") {
		dest.RequestTTY = src.RequestTTY
		dest.markSet("RequestTTY")
	}
	if !dest.isSet("RemoteCommand") && src.isSet("RemoteCommand") {
		dest.RemoteCommand = src.RemoteCommand
		dest.markSet("RemoteCommand")
	}
	if !dest.isSet("LocalCommand") && src.isSet("LocalCommand") {
		dest.LocalCommand = src.LocalCommand
		dest.markSet("LocalCommand")
	}
	if !dest.isSet("PermitLocalCommand") && src.PermitLocalCommand.IsSet() {
		dest.PermitLocalCommand = src.PermitLocalCommand
		dest.markSet("PermitLocalCommand")
	}
	if len(dest.SendEnv) == 0 && len(src.SendEnv) > 0 {
		dest.SendEnv = src.SendEnv
	}
	if !dest.isSet("ProxyCommand") && src.isSet("ProxyCommand") {
		dest.ProxyCommand = src.ProxyCommand
		dest.markSet("ProxyCommand")
	}
	if !dest.isSet("Ciphers") && src.isSet("Ciphers") {
		dest.Ciphers = src.Ciphers
		dest.markSet("Ciphers")
	}
	if !dest.isSet("MACs") && src.isSet("MACs") {
		dest.MACs = src.MACs
		dest.markSet("MACs")
	}
	if !dest.isSet("KexAlgorithms") && src.isSet("KexAlgorithms") {
		dest.KexAlgorithms = src.KexAlgorithms
		dest.markSet("KexAlgorithms")
	}
	if !dest.isSet("CASignatureAlgorithms") && src.isSet("CASignatureAlgorithms") {
		dest.CASignatureAlgorithms = src.CASignatureAlgorithms
		dest.markSet("CASignatureAlgorithms")
	}
	if !dest.isSet("HostbasedAcceptedAlgorithms") && src.isSet("HostbasedAcceptedAlgorithms") {
		dest.HostbasedAcceptedAlgorithms = src.HostbasedAcceptedAlgorithms
		dest.markSet("HostbasedAcceptedAlgorithms")
	}
	if !dest.isSet("PubkeyAcceptedAlgorithms") && src.isSet("PubkeyAcceptedAlgorithms") {
		dest.PubkeyAcceptedAlgorithms = src.PubkeyAcceptedAlgorithms
		dest.markSet("PubkeyAcceptedAlgorithms")
	}
	if !dest.isSet("RekeyLimit") && src.isSet("RekeyLimit") {
		dest.RekeyLimit = src.RekeyLimit
		dest.markSet("RekeyLimit")
	}
	if !dest.isSet("UpdateHostKeys") && src.isSet("UpdateHostKeys") {
		dest.UpdateHostKeys = src.UpdateHostKeys
		dest.markSet("UpdateHostKeys")
	}
	if !dest.isSet("Tunnel") && src.isSet("Tunnel") {
		dest.Tunnel = src.Tunnel
		dest.markSet("Tunnel")
	}
	if !dest.isSet("TunnelDevice") && src.isSet("TunnelDevice") {
		dest.TunnelDevice = src.TunnelDevice
		dest.markSet("TunnelDevice")
	}
	if !dest.isSet("EscapeChar") && src.isSet("EscapeChar") {
		dest.EscapeChar = src.EscapeChar
		dest.markSet("EscapeChar")
	}
	if !dest.isSet("EnableEscapeCommandline") && src.EnableEscapeCommandline.IsSet() {
		dest.EnableEscapeCommandline = src.EnableEscapeCommandline
		dest.markSet("EnableEscapeCommandline")
	}
	if !dest.isSet("CanonicalizeHostname") && src.isSet("CanonicalizeHostname") {
		dest.CanonicalizeHostname = src.CanonicalizeHostname
		dest.markSet("CanonicalizeHostname")
	}
	if !dest.isSet("CanonicalizeMaxDots") && src.isSet("CanonicalizeMaxDots") {
		dest.CanonicalizeMaxDots = src.CanonicalizeMaxDots
		dest.markSet("CanonicalizeMaxDots")
	}
	if !dest.isSet("CanonicalizeFallbackLocal") && src.CanonicalizeFallbackLocal.IsSet() {
		dest.CanonicalizeFallbackLocal = src.CanonicalizeFallbackLocal
		dest.markSet("CanonicalizeFallbackLocal")
	}
	if !dest.isSet("Tag") && src.isSet("Tag") {
		dest.Tag = src.Tag
		dest.markSet("Tag")
	}

	dest.IgnoreUnknown = append(dest.IgnoreUnknown, src.IgnoreUnknown...)

	if dest.UnknownOptions == nil {
		dest.UnknownOptions = make(map[string][]string)
	}
	for k, v := range src.UnknownOptions {
		dest.UnknownOptions[k] = append(dest.UnknownOptions[k], v...)
	}

	if dest.SetEnv == nil {
		dest.SetEnv = make(map[string]string)
	}
	for k, v := range src.SetEnv {
		if _, exists := dest.SetEnv[k]; !exists {
			dest.SetEnv[k] = v
		}
	}
}

func matchPatterns(patterns []string, hostname string) bool {
	for _, pattern := range patterns {
		if matchPattern(pattern, hostname) {
			return true
		}
	}
	return false
}

func (c *Config) GetHostConfig(hostname string) SSHOptions {
	opts := c.GetConfigForHost(hostname)

	if opts.Hostname == "" {
		opts.Hostname = hostname
	}

	if strings.Contains(opts.Hostname, "%h") {
		tempCtx := SSHOptions{
			Hostname: hostname,
			User:     opts.User,
			Port:     opts.Port,
		}
		opts.Hostname = expandTokens(opts.Hostname, &tempCtx)
	}

	expandAllTokens(&opts, &opts)

	return opts
}

func (c *Config) GetHostConfigWithCtx(ctx *MatchContext) SSHOptions {
	opts := c.GetConfigForHostWithCtx(ctx)

	if opts.Hostname == "" {
		opts.Hostname = ctx.Hostname
	}

	if strings.Contains(opts.Hostname, "%h") {
		tempCtx := SSHOptions{
			Hostname: ctx.Hostname,
			User:     opts.User,
			Port:     opts.Port,
		}
		opts.Hostname = expandTokens(opts.Hostname, &tempCtx)
	}

	expandAllTokens(&opts, &opts)

	return opts
}
