// Package gomod wraps the Go toolchain commands patchmap uses for local modules.
package gomod

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strings"
)

// Module mirrors the useful fields of `go list -m -json`.
type Module struct {
	Path      string  `json:"Path"`
	Version   string  `json:"Version"`
	Replace   *Module `json:"Replace,omitempty"`
	Main      bool    `json:"Main"`
	Indirect  bool    `json:"Indirect"`
	Dir       string  `json:"Dir"`
	GoMod     string  `json:"GoMod"`
	GoVersion string  `json:"GoVersion"`
	Sum       string  `json:"Sum"`
	GoModSum  string  `json:"GoModSum"`
	Error     *struct {
		Err string `json:"Err"`
	} `json:"Error,omitempty"`
}

// Edge is one module graph edge.
type Edge struct {
	From string
	To   string
}

// Coordinates returns module@version.
func (m Module) Coordinates() string {
	if m.Version == "" {
		return m.Path
	}
	return m.Path + "@" + m.Version
}

// ListModules runs `go list -m -json all` in dir.
func ListModules(ctx context.Context, dir string) ([]Module, error) {
	command := exec.CommandContext(ctx, "go", "list", "-m", "-json", "all")
	command.Dir = dir
	command.Env = toolEnv()
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = err.Error()
		}
		return nil, fmt.Errorf("go list -m: %s", message)
	}
	return ParseList(&stdout)
}

// ParseList parses a stream of `go list -m -json` objects.
func ParseList(reader io.Reader) ([]Module, error) {
	decoder := json.NewDecoder(reader)
	modules := make([]Module, 0)
	for {
		var module Module
		if err := decoder.Decode(&module); err != nil {
			if errors.Is(err, io.EOF) {
				break
			}
			return nil, err
		}
		modules = append(modules, module)
	}
	return modules, nil
}

// MainModule returns the main module from a list.
func MainModule(modules []Module) (Module, bool) {
	for _, module := range modules {
		if module.Main {
			return module, true
		}
	}
	return Module{}, false
}

// Graph runs `go mod graph` in dir.
func Graph(ctx context.Context, dir string) ([]Edge, error) {
	command := exec.CommandContext(ctx, "go", "mod", "graph")
	command.Dir = dir
	command.Env = toolEnv()
	var stdout, stderr bytes.Buffer
	command.Stdout = &stdout
	command.Stderr = &stderr
	if err := command.Run(); err != nil {
		message := strings.TrimSpace(stderr.String())
		if message == "" {
			message = err.Error()
		}
		return nil, fmt.Errorf("go mod graph: %s", message)
	}
	return ParseGraph(&stdout)
}

// ParseGraph parses `go mod graph` output.
func ParseGraph(reader io.Reader) ([]Edge, error) {
	data, err := io.ReadAll(reader)
	if err != nil {
		return nil, err
	}
	edges := make([]Edge, 0)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) != 2 {
			continue
		}
		fromPath, fromVersion := splitCoordinates(fields[0])
		toPath, toVersion := splitCoordinates(fields[1])
		if fromPath == "go" {
			continue
		}
		edges = append(edges, Edge{
			From: coordinates(fromPath, fromVersion),
			To:   coordinates(toPath, toVersion),
		})
	}
	return edges, nil
}

func splitCoordinates(value string) (path, version string) {
	if index := strings.LastIndexByte(value, '@'); index >= 0 {
		return value[:index], value[index+1:]
	}
	return value, ""
}

func coordinates(path, version string) string {
	if version == "" {
		return path
	}
	return path + "@" + version
}

func toolEnv() []string {
	env := os.Environ()
	env = setEnv(env, "GOTOOLCHAIN", "local")
	return env
}

func setEnv(env []string, key, value string) []string {
	prefix := key + "="
	for index, entry := range env {
		if strings.HasPrefix(entry, prefix) {
			env[index] = prefix + value
			return env
		}
	}
	return append(env, prefix+value)
}
