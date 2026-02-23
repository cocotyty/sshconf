// Package ssh provides SSH client functionality using sshconf configurations
package ssh

import (
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"time"

	"github.com/cocotyty/sshconf"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

type Client struct {
	config *sshconf.SSHOptions
	client *ssh.Client
}

type Config struct {
	sshConfig *sshconf.Config
}

func NewConfigFromFile(path string) (*Config, error) {
	config, err := sshconf.ParseFile(path)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SSH config: %w", err)
	}
	return &Config{sshConfig: config}, nil
}

func NewConfigFromString(s string) (*Config, error) {
	config, err := sshconf.ParseString(s)
	if err != nil {
		return nil, fmt.Errorf("failed to parse SSH config: %w", err)
	}
	return &Config{sshConfig: config}, nil
}

func (c *Config) GetClientConfig(host string) (*ssh.ClientConfig, error) {
	opts := c.sshConfig.GetHostConfig(host)
	return createSSHConfig(&opts)
}

func (c *Config) Dial(host string) (*Client, error) {
	opts := c.sshConfig.GetHostConfig(host)

	clientConfig, err := createSSHConfig(&opts)
	if err != nil {
		return nil, fmt.Errorf("failed to create SSH config: %w", err)
	}

	targetHost := opts.Hostname
	if targetHost == "" {
		targetHost = host
	}
	port := opts.Port
	if port == 0 {
		port = 22
	}
	addr := fmt.Sprintf("%s:%d", targetHost, port)

	if opts.ProxyCommand != "" {
		return c.dialViaProxy(host, addr, clientConfig, &opts)
	}
	if len(opts.ProxyJump) > 0 {
		return c.dialViaJumpHost(host, addr, clientConfig, opts.ProxyJump[0])
	}

	client, err := ssh.Dial("tcp", addr, clientConfig)
	if err != nil {
		return nil, fmt.Errorf("failed to dial %s: %w", addr, err)
	}

	return &Client{
		config: &opts,
		client: client,
	}, nil
}

func createSSHConfig(opts *sshconf.SSHOptions) (*ssh.ClientConfig, error) {
	config := &ssh.ClientConfig{
		User:            opts.User,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
	}

	if opts.ConnectTimeout > 0 {
		config.Timeout = time.Duration(opts.ConnectTimeout) * time.Second
	}

	authMethods := []ssh.AuthMethod{}

	if opts.ForwardAgent == "yes" || opts.IdentityAgent != "" {
		if agentAuth := getAgentAuth(); agentAuth != nil {
			authMethods = append(authMethods, agentAuth)
		}
	}

	for _, identityFile := range opts.IdentityFile {
		if keyAuth := getKeyAuth(identityFile); keyAuth != nil {
			authMethods = append(authMethods, keyAuth)
		}
	}

	if len(authMethods) == 0 {
		return nil, fmt.Errorf("no authentication methods available")
	}

	config.Auth = authMethods

	return config, nil
}

func getAgentAuth() ssh.AuthMethod {
	if sock := os.Getenv("SSH_AUTH_SOCK"); sock != "" {
		conn, err := net.Dial("unix", sock)
		if err != nil {
			return nil
		}
		return ssh.PublicKeysCallback(agent.NewClient(conn).Signers)
	}
	return nil
}

func getKeyAuth(keyPath string) ssh.AuthMethod {
	if len(keyPath) > 0 && keyPath[0] == '~' {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil
		}
		keyPath = filepath.Join(home, keyPath[1:])
	}

	key, err := os.ReadFile(keyPath)
	if err != nil {
		return nil
	}

	signer, err := ssh.ParsePrivateKey(key)
	if err != nil {
		return nil
	}

	return ssh.PublicKeys(signer)
}

type proxyConn struct {
	cmd    *exec.Cmd
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr io.ReadCloser
	laddr  net.Addr
	raddr  net.Addr
	mu     sync.Mutex
	closed bool
}

func (c *proxyConn) Read(b []byte) (n int, err error) {
	return c.stdout.Read(b)
}

func (c *proxyConn) Write(b []byte) (n int, err error) {
	return c.stdin.Write(b)
}

func (c *proxyConn) Close() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.closed {
		return nil
	}
	c.closed = true
	c.stdin.Close()
	c.stdout.Close()
	c.stderr.Close()
	return c.cmd.Process.Kill()
}

func (c *proxyConn) LocalAddr() net.Addr {
	return c.laddr
}

func (c *proxyConn) RemoteAddr() net.Addr {
	return c.raddr
}

func (c *proxyConn) SetDeadline(t time.Time) error {
	return nil
}

func (c *proxyConn) SetReadDeadline(t time.Time) error {
	return nil
}

func (c *proxyConn) SetWriteDeadline(t time.Time) error {
	return nil
}

type dummyAddr struct {
	network string
	addr    string
}

func (a *dummyAddr) Network() string { return a.network }
func (a *dummyAddr) String() string  { return a.addr }

func (c *Config) dialViaProxy(host, addr string, config *ssh.ClientConfig, opts *sshconf.SSHOptions) (*Client, error) {
	proxyCmd := opts.ProxyCommand

	shell := os.Getenv("SHELL")
	if shell == "" {
		shell = "/bin/sh"
	}

	cmd := exec.Command(shell, "-c", proxyCmd)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdin pipe: %w", err)
	}

	stdout, err := cmd.StdoutPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stdout pipe: %w", err)
	}

	stderr, err := cmd.StderrPipe()
	if err != nil {
		return nil, fmt.Errorf("failed to create stderr pipe: %w", err)
	}

	if err := cmd.Start(); err != nil {
		return nil, fmt.Errorf("failed to start proxy command: %w", err)
	}

	conn := &proxyConn{
		cmd:    cmd,
		stdin:  stdin,
		stdout: stdout,
		stderr: stderr,
		laddr:  &dummyAddr{"tcp", "127.0.0.1:0"},
		raddr:  &dummyAddr{"tcp", addr},
	}

	go func() {
		buf := make([]byte, 1024)
		for {
			n, err := stderr.Read(buf)
			if err != nil {
				return
			}
			os.Stderr.Write(buf[:n])
		}
	}()

	clientConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		conn.Close()
		return nil, fmt.Errorf("failed to establish SSH connection via proxy: %w", err)
	}

	client := ssh.NewClient(clientConn, chans, reqs)

	hostConfig := c.sshConfig.GetHostConfig(host)
	return &Client{
		config: &hostConfig,
		client: client,
	}, nil
}

func (c *Config) dialViaJumpHost(host, addr string, config *ssh.ClientConfig, jumpHost string) (*Client, error) {
	jumpClient, err := c.Dial(jumpHost)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to jump host %s: %w", jumpHost, err)
	}

	conn, err := jumpClient.client.Dial("tcp", addr)
	if err != nil {
		return nil, fmt.Errorf("failed to dial %s through jump host: %w", addr, err)
	}

	clientConn, chans, reqs, err := ssh.NewClientConn(conn, addr, config)
	if err != nil {
		return nil, fmt.Errorf("failed to establish SSH connection through jump host: %w", err)
	}

	client := ssh.NewClient(clientConn, chans, reqs)

	hostConfig := c.sshConfig.GetHostConfig(host)
	return &Client{
		config: &hostConfig,
		client: client,
	}, nil
}

func (c *Client) Session() (*ssh.Session, error) {
	return c.client.NewSession()
}

func (c *Client) Close() error {
	if c.client != nil {
		return c.client.Close()
	}
	return nil
}

func (c *Client) Client() *ssh.Client {
	return c.client
}

func (c *Client) Config() *sshconf.SSHOptions {
	return c.config
}
