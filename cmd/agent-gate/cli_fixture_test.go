package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sync"
	"testing"
	"time"
)

var (
	cliFixtureDirectory string
	cliFixture          = sync.OnceValues(buildCLIFixture)
)

func TestMain(tests *testing.M) {
	code := tests.Run()
	if cliFixtureDirectory != "" {
		if err := os.RemoveAll(cliFixtureDirectory); err != nil {
			_, _ = fmt.Fprintf(os.Stderr, "remove Agent Gate CLI fixture: %v\n", err)
			code = 1
		}
	}

	os.Exit(code)
}

func buildCLIFixture() (string, error) {
	directory, err := os.MkdirTemp("", "agent-gate-test-cli-")
	if err != nil {
		return "", fmt.Errorf("create Agent Gate CLI fixture directory: %w", err)
	}

	cliFixtureDirectory = directory
	binary := filepath.Join(directory, "agent-gate")
	started := time.Now()
	command := exec.CommandContext(
		context.Background(),
		"go",
		"build",
		"-ldflags=-w",
		"-o",
		binary,
		".",
	)
	if output, err := command.CombinedOutput(); err != nil {
		return "", fmt.Errorf("build Agent Gate CLI fixture: %w\n%s", err, output)
	}

	_, _ = fmt.Fprintf(
		os.Stderr,
		"Built Agent Gate CLI fixture in %s.\n",
		time.Since(started).Round(time.Millisecond),
	)
	started = time.Now()
	command = exec.CommandContext(context.Background(), binary, "help")
	output, err := command.CombinedOutput()
	if err != nil {
		return "", fmt.Errorf("start Agent Gate CLI fixture: %w\n%s", err, output)
	}

	if !bytes.Contains(output, []byte("Usage: agent-gate")) {
		return "", errors.New("Agent Gate CLI fixture did not print help")
	}

	_, _ = fmt.Fprintf(
		os.Stderr,
		"Started Agent Gate CLI fixture in %s.\n",
		time.Since(started).Round(time.Millisecond),
	)

	return binary, nil
}

func testCLI(t *testing.T) string {
	t.Helper()
	binary, err := cliFixture()
	if err != nil {
		t.Fatal(err)
	}

	return binary
}

func copyTestCLI(t *testing.T, path string) {
	t.Helper()
	source, err := os.Open(testCLI(t))
	if err != nil {
		t.Fatal(err)
	}

	defer func() { _ = source.Close() }()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}

	destination, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o700)
	if err != nil {
		t.Fatal(err)
	}

	_, err = io.Copy(destination, source)
	if err := errors.Join(err, destination.Close()); err != nil {
		t.Fatal(err)
	}
}
