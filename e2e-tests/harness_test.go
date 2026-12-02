package e2e

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"
)

type result struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type podmanManager struct {
	binary  string
	root    string
	mu      sync.Mutex
	built   map[string]bool
	timeout time.Duration
}

var manager *podmanManager

func TestMain(m *testing.M) {
	if os.Getenv("PATCHMAP_E2E") != "1" {
		fmt.Println("e2e: skipping container tests; set PATCHMAP_E2E=1 to enable")
		os.Exit(0)
	}
	binary, err := exec.LookPath("podman")
	if err != nil {
		if os.Getenv("PATCHMAP_E2E_REQUIRED") == "1" {
			fmt.Fprintf(os.Stderr, "e2e: podman not found: %v\n", err)
			os.Exit(1)
		}
		fmt.Println("e2e: skipping container tests; podman not found")
		os.Exit(0)
	}
	_, file, _, ok := runtime.Caller(0)
	if !ok {
		fmt.Fprintln(os.Stderr, "e2e: cannot determine repository root")
		os.Exit(1)
	}
	root := filepath.Dir(filepath.Dir(file))
	manager = &podmanManager{
		binary:  binary,
		root:    root,
		built:   make(map[string]bool),
		timeout: 25 * time.Minute,
	}
	code := m.Run()
	if code != 0 || os.Getenv("PATCHMAP_E2E_KEEP_IMAGES") == "1" {
		fmt.Println("e2e: keeping container images for debugging")
	} else {
		manager.cleanup()
	}
	os.Exit(code)
}

func (p *podmanManager) imageTag(example string) string {
	name := strings.NewReplacer("/", "-", "_", "-", ".", "-").Replace(example)
	return "localhost/patchmap-e2e-" + name + ":test"
}

func (p *podmanManager) build(t *testing.T, example string) string {
	t.Helper()
	tag := p.imageTag(example)
	p.mu.Lock()
	built := p.built[tag]
	p.mu.Unlock()
	if built {
		return tag
	}

	containerfile := filepath.Join(p.root, "examples", example, "Containerfile")
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	command := exec.CommandContext(ctx, p.binary, "build", "-f", containerfile, "-t", tag, p.root)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		t.Fatalf("podman build %s failed: %v\nstdout:\n%s\nstderr:\n%s", example, err, tail(stdout.String()), tail(stderr.String()))
	}
	p.mu.Lock()
	p.built[tag] = true
	p.mu.Unlock()
	return tag
}

func (p *podmanManager) run(t *testing.T, image string, args ...string) result {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), p.timeout)
	defer cancel()
	runArgs := append([]string{"run", "--rm", "--label", "patchmap.e2e=true", image}, args...)
	command := exec.CommandContext(ctx, p.binary, runArgs...)
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	err := command.Run()
	result := result{Stdout: stdout.String(), Stderr: stderr.String()}
	if command.ProcessState != nil {
		result.ExitCode = command.ProcessState.ExitCode()
	}
	if ctx.Err() == context.DeadlineExceeded {
		t.Fatalf("podman run %s timed out\nstdout:\n%s\nstderr:\n%s", image, tail(result.Stdout), tail(result.Stderr))
	}
	if err != nil {
		if _, ok := err.(*exec.ExitError); !ok {
			t.Fatalf("podman run %s failed: %v\nstdout:\n%s\nstderr:\n%s", image, err, tail(result.Stdout), tail(result.Stderr))
		}
	}
	return result
}

func (p *podmanManager) cleanup() {
	p.mu.Lock()
	tags := make([]string, 0, len(p.built))
	for tag := range p.built {
		tags = append(tags, tag)
	}
	p.mu.Unlock()
	for _, tag := range tags {
		_ = exec.Command(p.binary, "rmi", "-f", tag).Run()
	}
}

func tail(value string) string {
	const limit = 16000
	if len(value) <= limit {
		return value
	}
	return "...[truncated]...\n" + value[len(value)-limit:]
}
