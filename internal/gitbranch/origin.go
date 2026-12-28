package gitbranch

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"
	"sync"

	"goodkind.io/agent-gate/internal/fileaccess"

	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
)

var errPathRequired = errors.New("specify a repository path")

// RemotePath returns the configured remote URL for a path.
//
// Each event reads the local settings before applying exclusions.
//
//   - An exempt checkout returns an empty URL.
//   - An ignored path returns an empty URL when respectIgnore is true.
func RemotePath(
	ctx context.Context,
	path string,
	remote string,
	exemptKey string,
	respectIgnore bool,
) (string, error) {
	if path == "" {
		return "", errPathRequired
	}

	target := cleanStatePath(path)
	start := nearestExistingDir(target)

	root, gitDir, err := findWorktreeRoot(fileaccess.FromContext(ctx), start)
	if err != nil {
		return "", err
	}

	facts, err := eventRepository(ctx, gitDir)
	if err != nil {
		return "", err
	}

	selected := facts.local.Remotes[remote]
	if selected == nil || len(selected.URLs) == 0 {
		return "", nil
	}

	if exemptPathApplies(facts.common, exemptKey, facts.local) {
		return "", nil
	}

	if respectIgnore {
		ignored, ignoreErr := facts.ignoredPath(root, target)
		if ignoreErr != nil || ignored {
			return "", ignoreErr
		}
	}

	return selected.URLs[0], nil
}

func loadRepository(files *fileaccess.Check, gitDir string) (*repositoryFacts, error) {
	var facts *repositoryFacts
	var readErr error

	if err := readWithin(
		files,
		gitDir,
		func() { facts, readErr = readRepository(gitDir) },
	); err != nil {
		return nil, err
	}

	return facts, readErr
}

func readRepository(gitDir string) (*repositoryFacts, error) {
	common, err := resolveCommonDir(gitDir)
	if err != nil {
		return nil, err
	}

	storer := openStorer(gitDir, common)
	local, err := repositorySettings(gitDir, common, headBranch(storer))
	if err != nil {
		return nil, err
	}

	// Section creates missing sections. Initialize them before concurrent reads.
	local.Raw.Section("core")

	return &repositoryFacts{
		common: common,
		local:  local,
		index:  sync.OnceValues(storer.Index),
	}, nil
}

func expandPath(path string) string {
	if suffix, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, suffix)
		}
	}

	return path
}

func exemptPathApplies(common, key string, configs ...*config.Config) bool {
	section, option, ok := strings.Cut(key, ".")
	if !ok {
		return false
	}

	common = cleanStatePath(common)

	for _, cfg := range configs {
		if !cfg.Raw.HasSection(section) {
			continue
		}

		for _, value := range cfg.Raw.Section(section).OptionAll(option) {
			p := expandPath(value)
			if !filepath.IsAbs(p) {
				continue
			}

			dir := cleanStatePath(p)
			if dir != "" &&
				(common == dir || strings.HasPrefix(common, dir+string(filepath.Separator))) {
				return true
			}
		}
	}

	return false
}

func (facts *repositoryFacts) ignoredPath(root, target string) (bool, error) {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		slog.Warn("resolve repository target failed", "err", err)

		return false, fmt.Errorf("resolve repository target: %w", err)
	}

	if rel == "." {
		return false, nil
	}

	idx, err := facts.index()
	if err != nil {
		slog.Warn("read Git index failed", "err", err)

		return false, fmt.Errorf("read Git index: %w", err)
	}

	for _, entry := range idx.Entries {
		if entry.Name == rel || strings.HasPrefix(entry.Name, rel+"/") {
			return false, nil
		}
	}

	return matchesIgnoreRules(rel, root, facts.common, facts.local)
}

func matchesIgnoreRules(rel, root, common string, local *config.Config) (bool, error) {
	excludes := local.Raw.Section("core").Option("excludesfile")

	if excludes == "" {
		base := os.Getenv(configHomeEnv)
		if base == "" {
			home, err := os.UserHomeDir()
			if err != nil {
				slog.Warn("locate Git user configuration failed", "err", err)

				return false, fmt.Errorf("locate Git user configuration: %w", err)
			}

			base = filepath.Join(home, ".config")
		}

		excludes = filepath.Join(base, "git", "ignore")
	}

	var patterns []gitignore.Pattern

	for _, file := range []string{
		cleanStatePath(expandPath(excludes)),
		filepath.Join(common, "info", "exclude"),
	} {
		if err := appendPatterns(&patterns, file, nil); err != nil {
			return false, err
		}
	}

	parts := strings.Split(rel, "/")
	dir := root

	for depth, part := range parts {
		ignoreFile := filepath.Join(dir, ".gitignore")
		if err := appendPatterns(&patterns, ignoreFile, parts[:depth]); err != nil {
			return false, err
		}

		dir = filepath.Join(dir, part)
		info, statErr := os.Stat(dir)
		isDir := depth < len(parts)-1 || statErr == nil && info.IsDir()
		if gitignore.NewMatcher(patterns).Match(parts[:depth+1], isDir) {
			return true, nil
		}
	}

	return false, nil
}

func appendPatterns(patterns *[]gitignore.Pattern, path string, domain []string) error {
	file, err := os.OpenInRoot(filepath.Dir(path), filepath.Base(path))
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		slog.Warn("open ignore file failed", "err", err)

		return fmt.Errorf("open ignore file: %w", err)
	}

	defer file.Close()

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := scanner.Text()
		if line != "" && !strings.HasPrefix(line, "#") {
			*patterns = append(*patterns, gitignore.ParsePattern(line, domain))
		}
	}

	if err := scanner.Err(); err != nil {
		slog.Warn("read ignore file failed", "err", err)

		return fmt.Errorf("read ignore file: %w", err)
	}

	return nil
}
