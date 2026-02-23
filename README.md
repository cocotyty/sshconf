# sshconf

[![Go Reference](https://pkg.go.dev/badge/github.com/cocotyty/sshconf.svg)](https://pkg.go.dev/github.com/cocotyty/sshconf)
[![Go Report Card](https://goreportcard.com/badge/github.com/cocotyty/sshconf)](https://goreportcard.com/report/github.com/cocotyty/sshconf)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](https://opensource.org/licenses/MIT)

A complete Go implementation of OpenSSH client configuration parsing, following the [ssh_config(5)](https://man.openbsd.org/ssh_config.5) specification.

## Why sshconf?

- **Complete Spec Compliance** - Supports all standard SSH config options and directives
- **Match Directive** - Full support for conditional configuration with `Match exec`, `Match host`, `Match user`, etc.
- **Proper Semantics** - Correctly implements "first obtained value wins" for single-value options
- **Token Expansion** - All tokens supported: `%h`, `%p`, `%r`, `%u`, `%d`, `%L`, `%l`, `%n`, `%C`
- **Include Support** - Conditional includes inside Host/Match blocks
- **Zero Dependencies** - Pure Go, only standard library for core parsing

## Installation

```bash
go get github.com/cocotyty/sshconf
```

## Quick Start

```go
package main

import (
    "fmt"
    "github.com/cocotyty/sshconf"
)

func main() {
    // Parse SSH config file
    config, err := sshconf.ParseFile("~/.ssh/config")
    if err != nil {
        panic(err)
    }

    // Get fully resolved configuration for a host
    opts := config.GetHostConfig("myserver.example.com")

    fmt.Printf("Hostname: %s\n", opts.Hostname)
    fmt.Printf("User: %s\n", opts.User)
    fmt.Printf("Port: %d\n", opts.Port)
    fmt.Printf("Identity Files: %v\n", opts.IdentityFile)
}
```

## Features

### Core Parsing

- ✅ All standard SSH configuration options
- ✅ Host pattern matching with wildcards (`*`, `?`)
- ✅ Pattern negation (`!pattern`)
- ✅ Case-insensitive keywords
- ✅ Quoted values with spaces
- ✅ Key=Value and Key Value syntax

### Directives

| Directive | Status | Notes |
|-----------|--------|-------|
| `Host` | ✅ | Pattern matching with wildcards |
| `Match` | ✅ | All criteria: `all`, `canonical`, `final`, `exec`, `localnetwork`, `host`, `originalhost`, `tagged`, `user`, `localuser` |
| `Include` | ✅ | Supports globs, conditional in Host/Match blocks |
| `IgnoreUnknown` | ✅ | Suppress warnings for unknown options |
| `Tag` | ✅ | For use with `Match tagged` |

### Token Expansion

| Token | Description |
|-------|-------------|
| `%%` | Literal `%` |
| `%d` | Local user's home directory |
| `%h` | Target hostname |
| `%i` | Local user ID (UID) |
| `%L` | Local hostname (first component) |
| `%l` | Local hostname (full) |
| `%n` | Original hostname |
| `%p` | Port number |
| `%r` | Remote username |
| `%u` | Local username |
| `%C` | Connection hash |

### Match Conditions

```go
// Create match context with tags
ctx := sshconf.NewMatchContext("server.example.com", "server", "admin")
ctx = ctx.WithTags([]string{"production"})
ctx = ctx.WithCanonical(true)

// Get config with context
opts := config.GetConfigForHostWithCtx(ctx)
```

Supported Match criteria:
- `all` - Always matches
- `canonical` - Matches during canonicalized pass
- `final` - Matches during final pass
- `exec command` - Execute command, match if exit code is 0
- `localnetwork cidr,...` - Match local network interfaces
- `host pattern,...` - Match target hostname
- `originalhost pattern,...` - Match original hostname
- `tagged tag,...` - Match tags
- `user pattern,...` - Match remote username
- `localuser pattern,...` - Match local username

## SSH Client Package

The `ssh` subpackage provides a ready-to-use SSH client:

```go
import sshpkg "github.com/cocotyty/sshconf/ssh"

func main() {
    // Create config
    config, err := sshpkg.NewConfigFromFile("~/.ssh/config")
    if err != nil {
        panic(err)
    }

    // Connect (supports ProxyCommand and ProxyJump)
    client, err := config.Dial("myserver")
    if err != nil {
        panic(err)
    }
    defer client.Close()

    // Execute command
    session, err := client.Session()
    if err != nil {
        panic(err)
    }
    defer session.Close()

    output, err := session.Output("uptime")
    fmt.Println(string(output))
}
```

## Configuration Semantics

SSH uses "for each parameter, the first obtained value will be used":

```sshconfig
# ❌ Wrong - defaults won't apply
Host *
    User defaultuser
    Port 22

Host *.work.com
    Port 2222      # Ignored! Port already set by Host *

# ✅ Correct - put defaults last
Host *.work.com
    Port 2222
    User workuser

Host *
    User defaultuser
    Port 22
```

### Option Types

| Type | Behavior | Examples |
|------|----------|----------|
| Single-value | First match wins | `Hostname`, `User`, `Port` |
| List | Accumulate from all matches | `IdentityFile`, `LocalForward` |
| Boolean | First explicit setting wins | `Compression`, `ForwardX11` |

## API Reference

### Config Methods

```go
// Parse from different sources
config, err := sshconf.ParseFile("~/.ssh/config")
config, err := sshconf.ParseString(configString)
config, err := sshconf.Parse(reader)

// Get configuration for a host
opts := config.GetHostConfig("hostname")

// Get with context (for Match conditions)
ctx := sshconf.NewMatchContext("hostname", "originalhost", "user")
opts := config.GetConfigForHostWithCtx(ctx)

// Get with canonicalization
opts := config.GetHostConfigCanonicalized("hostname", "user", []string{"tags"})
```

### SSHOptions Fields

```go
type SSHOptions struct {
    Hostname           string
    Port               int
    User               string
    IdentityFile       []string
    ProxyCommand       string
    ProxyJump          []string
    ForwardAgent       string
    Compression        Tristate  // Unset, Yes, No
    // ... and 100+ more options
}
```

## Project Structure

```
sshconf/
├── types.go           # Type definitions (Tristate, SSHOptions, etc.)
├── parser.go          # Configuration parsing
├── matcher.go         # Host matching and option merging
├── expand.go          # Token and path expansion
├── canonicalize.go    # Hostname canonicalization
├── ssh/               # SSH client package
│   └── client.go      # Dial, Session, ProxyCommand support
└── test_cases/        # Test configurations
    ├── basic/
    ├── advanced/
    └── real_world/
```

## Testing

```bash
# Run all tests
go test ./...

# Run with coverage
go test -cover ./...

# Run specific test
go test -v -run TestMatchEvaluate ./...
```

## Compatibility

- Go 1.21+
- Tested against OpenSSH 8.0+ configuration format
- Compatible with Linux, macOS, and BSD

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch (`git checkout -b feature/amazing`)
3. Add tests for new functionality
4. Ensure all tests pass (`go test ./...`)
5. Commit changes (`git commit -m 'Add amazing feature'`)
6. Push to branch (`git push origin feature/amazing`)
7. Open a Pull Request

## License

[MIT License](LICENSE)

## Acknowledgments

- [OpenSSH](https://www.openssh.com/) - The reference implementation
- [ssh_config(5)](https://man.openbsd.org/ssh_config.5) - The specification
