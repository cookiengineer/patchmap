package lsp

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Options controls a language-server session.
type Options struct {
	CacheDir    string
	Timeout     time.Duration
	Env         []string
	Log         io.Writer
	InitOptions json.RawMessage
}

// Session is a running language server and its initialized client.
type Session struct {
	Profile   Profile
	Client    *Client
	cmd       *exec.Cmd
	transport *processTransport
	closeOnce sync.Once
}

// StartSession launches a profile and performs the LSP handshake.
func StartSession(ctx context.Context, profile Profile, root string, opts Options) (*Session, error) {
	if profile.Command == "" {
		return nil, fmt.Errorf("lsp: profile %q has no command", profile.Name)
	}
	command := exec.Command(profile.Command, profile.Args...)
	command.Dir = root
	command.Env = mergeEnvironment(os.Environ(), opts.Env, profile.Env)

	stdin, err := command.StdinPipe()
	if err != nil {
		return nil, err
	}
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	stderr := &safeBuffer{limit: 1 << 20}
	command.Stderr = stderr
	if err := command.Start(); err != nil {
		return nil, fmt.Errorf("start %s: %w", profile.Command, err)
	}

	transport := &processTransport{stdin: stdin, stdout: stdout, stderr: stderr}
	client := NewClient(transport)
	if opts.Log != nil {
		client.SetLog(opts.Log)
	}
	session := &Session{Profile: profile, Client: client, cmd: command, transport: transport}

	timeout := opts.Timeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	initCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	initOptions := opts.InitOptions
	if len(initOptions) == 0 {
		initOptions = profile.InitOptions
	}
	if _, err := client.Initialize(initCtx, root, initOptions); err != nil {
		_ = session.Close(context.Background())
		return nil, fmt.Errorf("initialize %s: %w (stderr: %s)", profile.Name, err, strings.TrimSpace(stderr.String()))
	}
	return session, nil
}

// LSP returns the initialized client.
func (s *Session) LSP() *Client {
	if s == nil {
		return nil
	}
	return s.Client
}

// Stderr returns captured server stderr.
func (s *Session) Stderr() string {
	if s == nil || s.transport == nil {
		return ""
	}
	return strings.TrimSpace(s.transport.stderr.String())
}

// Close shuts the server down, then kills it if necessary.
func (s *Session) Close(ctx context.Context) error {
	if s == nil {
		return nil
	}
	var closeErr error
	s.closeOnce.Do(func() {
		if s.Client != nil {
			shutdownCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
			_ = s.Client.Shutdown(shutdownCtx)
			cancel()
			_ = s.Client.Close()
		}
		if s.cmd != nil && s.cmd.Process != nil {
			done := make(chan error, 1)
			go func() { done <- s.cmd.Wait() }()
			select {
			case <-done:
			case <-time.After(2 * time.Second):
				_ = s.cmd.Process.Kill()
				<-done
			}
		}
	})
	return closeErr
}

type processTransport struct {
	stdin  io.WriteCloser
	stdout io.ReadCloser
	stderr *safeBuffer
}

func (t *processTransport) Read(data []byte) (int, error)  { return t.stdout.Read(data) }
func (t *processTransport) Write(data []byte) (int, error) { return t.stdin.Write(data) }
func (t *processTransport) Close() error {
	_ = t.stdin.Close()
	return t.stdout.Close()
}

type safeBuffer struct {
	mu        sync.Mutex
	buffer    bytes.Buffer
	limit     int
	truncated bool
}

func (b *safeBuffer) Write(data []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	original := len(data)
	if b.buffer.Len() >= b.limit {
		b.truncated = true
		return original, nil
	}
	remaining := b.limit - b.buffer.Len()
	if len(data) > remaining {
		data = data[:remaining]
		b.truncated = true
	}
	_, _ = b.buffer.Write(data)
	return original, nil
}

func (b *safeBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	value := b.buffer.String()
	if b.truncated {
		value += "\n[stderr truncated]"
	}
	return value
}

func mergeEnvironment(base []string, overrides ...[]string) []string {
	env := append([]string(nil), base...)
	for _, group := range overrides {
		env = append(env, group...)
	}
	return env
}
