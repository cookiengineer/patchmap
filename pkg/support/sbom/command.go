package sbom

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/cookiengineer/patchmap/internal/cdx"
	"github.com/cookiengineer/patchmap/pkg/model"
)

// Command describes one trusted external command.
type Command struct {
	Name       string
	Executable string
	Args       []string
	Dir        string
	Env        []string
	Timeout    time.Duration
}

// CommandOutput contains captured, size-limited command output.
type CommandOutput struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

// RunCommand executes a command without a shell.
func RunCommand(ctx context.Context, command Command, opts Options) (*CommandOutput, error) {
	timeout := command.Timeout
	if timeout <= 0 {
		timeout = opts.Timeout
	}
	if timeout > 0 {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, timeout)
		defer cancel()
	}

	executable := command.Executable
	if executable == "" {
		executable = command.Name
	}
	if executable == "" {
		return nil, fmt.Errorf("empty command")
	}
	if !strings.ContainsAny(executable, `/\`) {
		resolved, err := exec.LookPath(executable)
		if err != nil {
			return nil, fmt.Errorf("%s not found: %w", executable, err)
		}
		executable = resolved
	}

	cmd := exec.CommandContext(ctx, executable, command.Args...)
	cmd.Dir = command.Dir
	env := mergeEnv(opts.Env, command.Env)
	cmd.Env = env
	stdout := newLimitedBuffer(4 << 20)
	stderr := newLimitedBuffer(4 << 20)
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	err := cmd.Run()
	output := &CommandOutput{
		Stdout: stdout.String(),
		Stderr: stderr.String(),
	}
	if cmd.ProcessState != nil {
		output.ExitCode = cmd.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		return output, fmt.Errorf("%s timed out after %s", displayName(command), timeout)
	}
	if err != nil {
		message := strings.TrimSpace(output.Stderr)
		if message == "" {
			message = err.Error()
		}
		return output, fmt.Errorf("%s failed: %s", displayName(command), redact(message, env))
	}
	return output, nil
}

// TempDir creates a temporary directory for generated artifacts.
func TempDir(opts Options, prefix string) (string, error) {
	base := opts.OutputDir
	if base == "" {
		base = os.TempDir()
	}
	if err := os.MkdirAll(base, 0o700); err != nil {
		return "", err
	}
	return os.MkdirTemp(base, "patchmap-"+prefix+"-")
}

// ReadBOM reads and validates a CycloneDX JSON or XML file.
func ReadBOM(path string) (*model.SBOM, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, "", err
	}
	format := cdx.FormatJSON
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) > 0 && trimmed[0] == '<' {
		format = cdx.FormatXML
	}
	sbom, err := cdx.Decode(bytes.NewReader(data), format)
	if err != nil {
		return nil, "", err
	}
	return sbom, string(format), nil
}

// ReadFirstBOM reads the first existing, valid BOM from the supplied paths.
func ReadFirstBOM(paths []string) (*model.SBOM, string, string, error) {
	var lastErr error
	for _, path := range paths {
		if path == "" {
			continue
		}
		if _, err := os.Stat(path); err != nil {
			continue
		}
		sbom, format, err := ReadBOM(path)
		if err != nil {
			lastErr = err
			continue
		}
		return sbom, path, format, nil
	}
	if lastErr != nil {
		return nil, "", "", lastErr
	}
	return nil, "", "", os.ErrNotExist
}

// WriteFile writes a helper file such as a Gradle init script.
func WriteFile(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o600)
}

func displayName(command Command) string {
	if command.Name != "" {
		return command.Name
	}
	if command.Executable != "" {
		return command.Executable
	}
	return "command"
}

func mergeEnv(base, overrides []string) []string {
	env := append([]string(nil), os.Environ()...)
	env = append(env, base...)
	env = append(env, overrides...)
	return env
}

func redact(value string, env []string) string {
	for _, entry := range env {
		key, secret, ok := strings.Cut(entry, "=")
		if !ok || len(secret) < 4 {
			continue
		}
		upper := strings.ToUpper(key)
		if strings.Contains(upper, "TOKEN") || strings.Contains(upper, "PASSWORD") ||
			strings.Contains(upper, "SECRET") || strings.Contains(upper, "CREDENTIAL") ||
			strings.Contains(upper, "AUTH") {
			value = strings.ReplaceAll(value, secret, "[REDACTED]")
		}
	}
	return value
}

type limitedBuffer struct {
	buffer    bytes.Buffer
	limit     int64
	written   int64
	truncated bool
}

func newLimitedBuffer(limit int64) *limitedBuffer {
	return &limitedBuffer{limit: limit}
}

func (b *limitedBuffer) Write(data []byte) (int, error) {
	original := len(data)
	if b.written >= b.limit {
		b.truncated = true
		return original, nil
	}
	remaining := b.limit - b.written
	if int64(len(data)) > remaining {
		data = data[:remaining]
		b.truncated = true
	}
	written, err := b.buffer.Write(data)
	b.written += int64(written)
	return original, err
}

func (b *limitedBuffer) String() string {
	if b.truncated {
		return b.buffer.String() + "\n[output truncated]"
	}
	return b.buffer.String()
}

var _ io.Writer = (*limitedBuffer)(nil)
