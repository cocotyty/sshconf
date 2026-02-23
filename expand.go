package sshconf

import (
	"fmt"
	"hash/fnv"
	"os"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
)

func expandTilde(path string) string {
	if !strings.HasPrefix(path, "~") {
		return path
	}

	if len(path) == 1 || path[1] == '/' || path[1] == filepath.Separator {
		home, err := os.UserHomeDir()
		if err != nil {
			return path
		}

		if path == "~" {
			return home
		}

		if path == "~/" || path == "~"+string(filepath.Separator) {
			return home + string(filepath.Separator)
		}
		rest := path[2:]
		if len(rest) > 0 && (rest[len(rest)-1] == '/' || rest[len(rest)-1] == filepath.Separator) {
			return filepath.Join(home, rest[:len(rest)-1]) + string(filepath.Separator)
		}
		return filepath.Join(home, rest)
	}

	idx := strings.IndexAny(path, "/\\")
	var username, rest string
	if idx == -1 {
		username = path[1:]
		rest = ""
	} else {
		username = path[1:idx]
		rest = path[idx:]
	}

	u, err := user.Lookup(username)
	if err != nil {
		return path
	}

	if rest == "" {
		return u.HomeDir
	}
	return filepath.Join(u.HomeDir, rest[1:])
}

func expandEnv(path string) string {
	return os.ExpandEnv(path)
}

func expandPath(path string) string {
	return expandEnv(expandTilde(path))
}

func expandTokens(s string, opts *SSHOptions) string {
	if opts == nil {
		opts = &SSHOptions{}
	}

	var result strings.Builder
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+1 < len(s) {
			switch s[i+1] {
			case '%':
				result.WriteByte('%')
				i++
			case 'd':
				if home, err := os.UserHomeDir(); err == nil {
					result.WriteString(home)
				}
				i++
			case 'h':
				result.WriteString(opts.Hostname)
				i++
			case 'i':
				if u, err := user.Current(); err == nil {
					result.WriteString(u.Uid)
				}
				i++
			case 'L':
				if hostname, err := os.Hostname(); err == nil {
					if idx := strings.Index(hostname, "."); idx > 0 {
						result.WriteString(hostname[:idx])
					} else {
						result.WriteString(hostname)
					}
				}
				i++
			case 'l':
				if hostname, err := os.Hostname(); err == nil {
					result.WriteString(hostname)
				}
				i++
			case 'n':
				if opts.HostKeyAlias != "" {
					result.WriteString(opts.HostKeyAlias)
				} else if opts.Hostname != "" {
					result.WriteString(opts.Hostname)
				}
				i++
			case 'p':
				if opts.Port != 0 {
					result.WriteString(strconv.Itoa(opts.Port))
				} else {
					result.WriteString("22")
				}
				i++
			case 'r':
				result.WriteString(opts.User)
				i++
			case 'u':
				if opts.User != "" {
					result.WriteString(opts.User)
				} else if u, err := user.Current(); err == nil {
					result.WriteString(u.Username)
				}
				i++
			case 'C':
				hash := computeConnectionHash(opts)
				result.WriteString(hash)
				i++
			default:
				result.WriteByte(s[i])
			}
		} else {
			result.WriteByte(s[i])
		}
	}

	return result.String()
}

func computeConnectionHash(opts *SSHOptions) string {
	var parts []string

	if hostname, err := os.Hostname(); err == nil {
		parts = append(parts, hostname)
	}
	parts = append(parts, opts.Hostname)
	if opts.Port != 0 {
		parts = append(parts, strconv.Itoa(opts.Port))
	} else {
		parts = append(parts, "22")
	}
	parts = append(parts, opts.User)

	h := fnv.New32a()
	for _, part := range parts {
		h.Write([]byte(part))
	}

	return fmt.Sprintf("%08x", h.Sum32())
}

func expandAllTokens(opts *SSHOptions, context *SSHOptions) {
	expandCtx := *context
	if opts.Hostname != "" {
		expandCtx.Hostname = opts.Hostname
	}
	if opts.User != "" {
		expandCtx.User = opts.User
	}
	if opts.Port != 0 {
		expandCtx.Port = opts.Port
	}

	opts.Hostname = expandTokens(opts.Hostname, &expandCtx)
	opts.User = expandTokens(opts.User, &expandCtx)
	opts.AddressFamily = expandTokens(opts.AddressFamily, &expandCtx)
	opts.BindAddress = expandTokens(opts.BindAddress, &expandCtx)
	opts.BindInterface = expandTokens(opts.BindInterface, &expandCtx)
	opts.PreferredAuthentications = expandTokens(opts.PreferredAuthentications, &expandCtx)
	opts.IdentityAgent = expandTokens(opts.IdentityAgent, &expandCtx)
	opts.HostKeyAlgorithms = expandTokens(opts.HostKeyAlgorithms, &expandCtx)
	opts.HostKeyAlias = expandTokens(opts.HostKeyAlias, &expandCtx)
	opts.StrictHostKeyChecking = expandTokens(opts.StrictHostKeyChecking, &expandCtx)
	opts.VerifyHostKeyDNS = expandTokens(opts.VerifyHostKeyDNS, &expandCtx)
	opts.KnownHostsCommand = expandTokens(opts.KnownHostsCommand, &expandCtx)
	opts.ForwardAgent = expandTokens(opts.ForwardAgent, &expandCtx)
	opts.ForwardX11Timeout = expandTokens(opts.ForwardX11Timeout, &expandCtx)
	opts.ControlMaster = expandTokens(opts.ControlMaster, &expandCtx)
	opts.ControlPath = expandTokens(opts.ControlPath, &expandCtx)
	opts.ControlPersist = expandTokens(opts.ControlPersist, &expandCtx)
	opts.LogLevel = expandTokens(opts.LogLevel, &expandCtx)
	opts.LogVerbose = expandTokens(opts.LogVerbose, &expandCtx)
	opts.RequestTTY = expandTokens(opts.RequestTTY, &expandCtx)
	opts.RemoteCommand = expandTokens(opts.RemoteCommand, &expandCtx)
	opts.LocalCommand = expandTokens(opts.LocalCommand, &expandCtx)
	opts.ProxyCommand = expandTokens(opts.ProxyCommand, &expandCtx)
	opts.Ciphers = expandTokens(opts.Ciphers, &expandCtx)
	opts.MACs = expandTokens(opts.MACs, &expandCtx)
	opts.KexAlgorithms = expandTokens(opts.KexAlgorithms, &expandCtx)
	opts.CASignatureAlgorithms = expandTokens(opts.CASignatureAlgorithms, &expandCtx)
	opts.HostbasedAcceptedAlgorithms = expandTokens(opts.HostbasedAcceptedAlgorithms, &expandCtx)
	opts.PubkeyAcceptedAlgorithms = expandTokens(opts.PubkeyAcceptedAlgorithms, &expandCtx)
	opts.RekeyLimit = expandTokens(opts.RekeyLimit, &expandCtx)
	opts.UpdateHostKeys = expandTokens(opts.UpdateHostKeys, &expandCtx)
	opts.Tunnel = expandTokens(opts.Tunnel, &expandCtx)
	opts.TunnelDevice = expandTokens(opts.TunnelDevice, &expandCtx)
	opts.EscapeChar = expandTokens(opts.EscapeChar, &expandCtx)
	opts.CanonicalizeHostname = expandTokens(opts.CanonicalizeHostname, &expandCtx)

	for i := range opts.IdentityFile {
		opts.IdentityFile[i] = expandPath(expandTokens(opts.IdentityFile[i], &expandCtx))
	}
	for i := range opts.CertificateFile {
		opts.CertificateFile[i] = expandPath(expandTokens(opts.CertificateFile[i], &expandCtx))
	}
	for i := range opts.UserKnownHostsFile {
		opts.UserKnownHostsFile[i] = expandPath(expandTokens(opts.UserKnownHostsFile[i], &expandCtx))
	}
	for i := range opts.GlobalKnownHostsFile {
		opts.GlobalKnownHostsFile[i] = expandPath(expandTokens(opts.GlobalKnownHostsFile[i], &expandCtx))
	}
	for i := range opts.LocalForward {
		opts.LocalForward[i] = expandTokens(opts.LocalForward[i], &expandCtx)
	}
	for i := range opts.RemoteForward {
		opts.RemoteForward[i] = expandTokens(opts.RemoteForward[i], &expandCtx)
	}
	for i := range opts.DynamicForward {
		opts.DynamicForward[i] = expandTokens(opts.DynamicForward[i], &expandCtx)
	}
	for i := range opts.ProxyJump {
		opts.ProxyJump[i] = expandTokens(opts.ProxyJump[i], &expandCtx)
	}
	for i := range opts.SendEnv {
		opts.SendEnv[i] = expandTokens(opts.SendEnv[i], &expandCtx)
	}
	for i := range opts.Include {
		opts.Include[i] = expandPath(expandTokens(opts.Include[i], &expandCtx))
	}
}
