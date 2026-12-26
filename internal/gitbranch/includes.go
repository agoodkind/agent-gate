package gitbranch

import (
	"bytes"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/go-git/gcfg"
	"github.com/go-git/go-git/v5/config"
	format "github.com/go-git/go-git/v5/plumbing/format/config"
)

type includeKind string

const (
	maxIncludeDepth                    = 10
	configHomeEnv                      = "XDG_CONFIG_HOME"
	includeDirectory       includeKind = "gitdir"
	includeFoldedDirectory includeKind = "gitdir/i"
	includeBranch          includeKind = "onbranch"
)

var (
	errIncludeDepth     = errors.New("maximum Git include depth exceeded")
	errIncludeCondition = errors.New("unsupported Git include condition")
)

type gitSettings struct {
	gitDir string
	branch string
	raw    *format.Config
}

func repositorySettings(gitDir, common, branch string) (*config.Config, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		slog.Warn("locate user Git configuration failed", "err", err)

		return nil, fmt.Errorf("locate user Git configuration: %w", err)
	}

	settings := gitSettings{gitDir: gitDir, branch: branch, raw: format.New()}

	for _, path := range settingsFiles(home, common) {
		if err := settings.include(path, 0); err != nil {
			return nil, err
		}
	}

	worktree := strings.ToLower(settings.raw.Section("extensions").Option("worktreeConfig"))
	if slices.Contains([]string{"true", "yes", "on", "1"}, worktree) {
		if err := settings.include(filepath.Join(gitDir, "config.worktree"), 0); err != nil {
			return nil, err
		}
	}

	var encoded bytes.Buffer
	if err := format.NewEncoder(&encoded).Encode(settings.raw); err != nil {
		slog.Warn("encode repository configuration failed", "err", err)

		return nil, fmt.Errorf("encode repository configuration: %w", err)
	}

	cfg, err := config.ReadConfig(&encoded)
	if err != nil {
		slog.Warn("parse repository configuration failed", "err", err)

		return nil, fmt.Errorf("parse repository configuration: %w", err)
	}

	return cfg, nil
}

func settingsFiles(home, common string) []string {
	var paths []string
	if os.Getenv("GIT_CONFIG_NOSYSTEM") == "" {
		system := os.Getenv("GIT_CONFIG_SYSTEM")
		if system == "" {
			system = "/etc/gitconfig"
		}

		paths = append(paths, system)
	}

	if global := os.Getenv("GIT_CONFIG_GLOBAL"); global != "" {
		paths = append(paths, global)
	} else {
		base := os.Getenv(configHomeEnv)
		if base == "" {
			base = filepath.Join(home, ".config")
		}

		paths = append(
			paths,
			filepath.Join(base, "git", "config"),
			filepath.Join(home, ".gitconfig"),
		)
	}

	return append(paths, filepath.Join(common, "config"))
}

func (settings *gitSettings) include(path string, depth int) error {
	if depth > maxIncludeDepth {
		return errIncludeDepth
	}

	resolved := cleanStatePath(path)
	file, err := os.OpenInRoot(filepath.Dir(resolved), filepath.Base(resolved))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		slog.Warn("open Git configuration failed", "err", err)

		return fmt.Errorf("open Git configuration: %w", err)
	}

	defer file.Close()

	read := func(section, sub, key, value string, implicit bool) error {
		if key == "" {
			return nil
		}

		if implicit {
			value = "true"
		}

		if !strings.EqualFold(key, "path") ||
			(!strings.EqualFold(section, "include") && !strings.EqualFold(section, "includeIf")) {
			settings.raw.AddOption(section, sub, key, value)

			return nil
		}

		if strings.EqualFold(section, "includeIf") {
			ok, matchErr := settings.applies(sub, filepath.Dir(path))
			if matchErr != nil || !ok {
				return matchErr
			}
		}

		next := expandPath(value)
		if !filepath.IsAbs(next) {
			next = filepath.Join(filepath.Dir(path), next)
		}

		return settings.include(next, depth+1)
	}
	if err := gcfg.ReadWithCallback(file, read); err != nil {
		slog.Warn("read Git configuration failed", "err", err)

		return fmt.Errorf("read Git configuration: %w", err)
	}

	return nil
}

func (settings *gitSettings) applies(condition, dir string) (bool, error) {
	kind, pattern, _ := strings.Cut(condition, ":")
	target := settings.gitDir
	if strings.HasSuffix(pattern, "/") {
		pattern += "**"
	}

	switch includeKind(strings.ToLower(kind)) {
	case includeDirectory, includeFoldedDirectory:
		pattern = expandPath(pattern)
		if strings.HasPrefix(pattern, "./") {
			pattern = filepath.Join(dir, pattern)
		} else if !filepath.IsAbs(pattern) {
			pattern = "**/" + pattern
		}

		if strings.EqualFold(kind, "gitdir/i") {
			target = strings.ToLower(target)
			pattern = strings.ToLower(pattern)
		}
	case includeBranch:
		target = settings.branch
	default:
		return false, errIncludeCondition
	}

	return matchComponents(pattern, target)
}

func matchComponents(pattern, target string) (bool, error) {
	parts := strings.Split(strings.TrimPrefix(target, "/"), "/")
	matches := make([]bool, len(parts)+1)
	matches[0] = true

	for part := range strings.SplitSeq(strings.TrimPrefix(pattern, "/"), "/") {
		if part == "**" {
			for i := range parts {
				matches[i+1] = matches[i+1] || matches[i]
			}

			continue
		}

		for index, name := range slices.Backward(parts) {
			matched, err := filepath.Match(part, name)
			if err != nil {
				slog.Warn("match Git include condition failed", "err", err)

				return false, fmt.Errorf("match Git include condition: %w", err)
			}

			matches[index+1] = matches[index] && matched
		}

		matches[0] = false
	}

	return matches[len(parts)], nil
}
