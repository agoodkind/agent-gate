package gitbranch

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/go-git/go-git/v5/config"
	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
	"github.com/go-git/go-git/v5/storage"
)

var (
	errPathRequired  = errors.New("specify a repository path")
	errInvalidOrigin = errors.New("invalid GitHub repository name in origin")
)

var repositoryName = regexp.MustCompile(`^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.-]+$`)

func protectionRepository(
	path string,
	directoryOnly bool,
	respectIgnore bool,
	directWorkKey string,
) (string, error) {
	if path == "" {
		return "", errPathRequired
	}

	target := cleanStatePath(path)
	start := nearestExistingDir(target)
	if directoryOnly && start != target {
		return "", nil
	}

	root, gitDir, err := findWorktreeRoot(start)
	if err != nil {
		return "", err
	}

	common, err := resolveCommonDir(gitDir)
	if err != nil {
		return "", err
	}

	storer := openStorer(gitDir, common)
	local, err := storer.Config()
	if err != nil {
		slog.Warn("read local repository configuration failed", "err", err)

		return "", fmt.Errorf("read local repository configuration: %w", err)
	}

	origin := local.Remotes["origin"]
	if origin == nil || len(origin.URLs) == 0 {
		return "", nil
	}

	global, err := config.LoadConfig(config.GlobalScope)
	if err != nil {
		slog.Warn("read global Git configuration failed", "err", err)

		return "", fmt.Errorf("read global Git configuration: %w", err)
	}

	if directWorkApplies(common, directWorkKey, local, global) {
		return "", nil
	}

	if respectIgnore {
		ignored, ignoreErr := ignoredPath(storer, root, common, target, local, global)
		if ignoreErr != nil || ignored {
			return "", ignoreErr
		}
	}

	return githubRepository(origin.URLs[0])
}

func githubRepository(remote string) (string, error) {
	for _, prefix := range []string{
		"https://github.com/",
		"http://github.com/",
		"git@github.com:",
		"ssh://git@github.com/",
	} {
		if name, found := strings.CutPrefix(remote, prefix); found {
			name = strings.TrimSuffix(strings.TrimSuffix(name, "/"), ".git")
			if !repositoryName.MatchString(name) || filepath.Clean(name) != name ||
				strings.HasPrefix(name, "../") {
				return "", errInvalidOrigin
			}

			return name, nil
		}
	}

	return "", nil
}

func expandPath(path string) string {
	if suffix, ok := strings.CutPrefix(path, "~/"); ok {
		if home, err := os.UserHomeDir(); err == nil {
			return filepath.Join(home, suffix)
		}
	}

	return path
}

func directWorkApplies(common, key string, configs ...*config.Config) bool {
	section, option, ok := strings.Cut(key, ".")
	if !ok {
		return false
	}

	common = cleanStatePath(common)

	for _, cfg := range configs {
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

func ignoredPath(
	storer storage.Storer,
	root string,
	common string,
	target string,
	local *config.Config,
	global *config.Config,
) (bool, error) {
	rel, err := filepath.Rel(root, target)
	if err != nil {
		slog.Warn("resolve repository target failed", "err", err)

		return false, fmt.Errorf("resolve repository target: %w", err)
	}

	if rel == "." {
		return false, nil
	}

	idx, err := storer.Index()
	if err != nil {
		slog.Warn("read Git index failed", "err", err)

		return false, fmt.Errorf("read Git index: %w", err)
	}

	for _, entry := range idx.Entries {
		if entry.Name == rel || strings.HasPrefix(entry.Name, rel+"/") {
			return false, nil
		}
	}

	return matchesIgnoreRules(rel, root, common, local, global)
}

func matchesIgnoreRules(rel, root, common string, local, global *config.Config) (bool, error) {
	excludes := local.Raw.Section("core").Option("excludesfile")
	if excludes == "" {
		excludes = global.Raw.Section("core").Option("excludesfile")
	}

	if excludes == "" {
		base := os.Getenv("XDG_CONFIG_HOME")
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
