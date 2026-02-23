package sshconf

import (
	"net"
	"strings"
)

func (c *Config) GetHostConfigCanonicalized(hostname, remoteUser string, tags []string) SSHOptions {
	ctx := NewMatchContext(hostname, hostname, remoteUser)
	ctx.Tags = tags

	opts := c.GetConfigForHostWithCtx(ctx)

	if opts.Hostname == "" {
		opts.Hostname = hostname
	}

	shouldCanonicalize := opts.CanonicalizeHostname == "yes" || opts.CanonicalizeHostname == "always"

	if shouldCanonicalize && len(opts.CanonicalDomains) > 0 {
		canonicalHost := c.tryCanonicalize(opts.Hostname, opts.CanonicalDomains, opts.CanonicalizeMaxDots)
		if canonicalHost != "" && canonicalHost != opts.Hostname {
			ctx2 := NewMatchContext(canonicalHost, hostname, remoteUser)
			ctx2.Tags = tags
			ctx2.IsCanonical = true

			opts2 := c.GetConfigForHostWithCtx(ctx2)

			if opts2.Hostname == "" {
				opts2.Hostname = canonicalHost
			}

			mergeOptions(&opts2, &opts)
			opts = opts2
			opts.Hostname = canonicalHost
		}
	}

	ctx3 := NewMatchContext(opts.Hostname, hostname, remoteUser)
	ctx3.Tags = tags
	ctx3.IsCanonical = shouldCanonicalize
	ctx3.IsFinal = true

	finalOpts := c.GetConfigForHostWithCtx(ctx3)

	mergeOptions(&finalOpts, &opts)

	if finalOpts.Hostname == "" {
		finalOpts.Hostname = opts.Hostname
	}

	if strings.Contains(finalOpts.Hostname, "%h") {
		tempCtx := SSHOptions{
			Hostname: hostname,
			User:     finalOpts.User,
			Port:     finalOpts.Port,
		}
		finalOpts.Hostname = expandTokens(finalOpts.Hostname, &tempCtx)
	}

	expandAllTokens(&finalOpts, &finalOpts)

	return finalOpts
}

func (c *Config) tryCanonicalize(hostname string, domains []string, maxDots int) string {
	dotCount := strings.Count(hostname, ".")
	if maxDots > 0 && dotCount > maxDots {
		return ""
	}

	if strings.Contains(hostname, ".") {
		if c.canResolveHost(hostname) {
			return hostname
		}
	}

	for _, domain := range domains {
		candidate := hostname + "." + strings.TrimPrefix(domain, ".")
		if c.canResolveHost(candidate) {
			return candidate
		}
	}

	return ""
}

func (c *Config) canResolveHost(hostname string) bool {
	_, err := net.LookupHost(hostname)
	return err == nil
}
