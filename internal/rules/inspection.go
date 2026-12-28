package rules

import (
	"context"
	"errors"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/config"
	"goodkind.io/agent-gate/internal/fileaccess"
	"goodkind.io/agent-gate/internal/rules/concerns/shellparse"
	"goodkind.io/gksyntax/shelldecomp"
)

var (
	errInspectionLimit    = errors.New("file inspection exceeds max_bytes")
	errInspectionFile     = errors.New("file inspection requires a readable regular file")
	errInspectionCanceled = errors.New("script inspection canceled")
	errInspectionHome     = errors.New("cannot resolve home directory for script inspection")
)

func inspectionSource(ctx context.Context, path string, limit int) (string, error) {
	var source string
	var readErr error

	if fileaccess.FromContext(ctx).Within(
		path,
		func() { source, readErr = loadInspectionSource(path, limit) },
	) != nil {
		return "", errInspectionFile
	}

	return source, readErr
}

func loadInspectionSource(path string, limit int) (string, error) {
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() {
		return "", errInspectionFile
	}

	if info.Size() > int64(limit) {
		return "", errInspectionLimit
	}

	file, err := os.Open(path)
	if err != nil {
		return "", errInspectionFile
	}
	defer file.Close()

	data, err := io.ReadAll(io.LimitReader(file, int64(limit)))
	if err != nil || int64(len(data)) != info.Size() {
		return "", errInspectionFile
	}

	return string(data), nil
}

func projectFileMatch(ctx context.Context, condition *config.Condition, root string) (bool, error) {
	if len(condition.RootMarkers) > 0 {
		found, ok := findProjectRoot(root, condition.RootMarkers)
		if !ok {
			return false, nil
		}

		root = found
	}

	for _, name := range condition.RequireAny {
		path := filepath.Join(root, name)
		if !pathExists(path) {
			continue
		}

		content, err := inspectionSource(ctx, path, condition.MaxBytes)
		if err != nil {
			return false, err
		}

		if condition.CompiledPattern().MatchString(content) {
			return true, nil
		}
	}

	return false, nil
}

type scriptInput struct {
	cwd    string
	source string
}

func scriptPatternMatch(
	ctx context.Context,
	condition *config.Condition,
	cwd string,
	source string,
) (bool, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return false, errInspectionHome
	}

	queue := []scriptInput{{cwd: cwd, source: source}}
	remaining := condition.MaxBytes
	seen := make(map[string]bool)

	for index := 0; index < len(queue); index++ {
		script := queue[index]
		for _, command := range shellparse.Parse(script.source, script.cwd, home).Commands() {
			if ctx.Err() != nil {
				return false, errInspectionCanceled
			}

			name, words := stripCommandWrappers(
				filepath.Base(command.Argv0),
				command.Args,
				condition.StripArgs,
			)
			if index > 0 &&
				condition.CompiledPattern().MatchString(
					strings.TrimSpace(name+" "+wordsTail(words)),
				) {
				return true, nil
			}

			if !slices.Contains(condition.SearchTools, name) {
				continue
			}

			body, readErr := scriptBody(
				ctx,
				command.Cwd,
				words,
				condition.InlineFlag,
				remaining,
				seen,
			)
			if readErr != nil {
				return false, readErr
			}

			if body != "" {
				remaining -= len(body)
				queue = append(queue, scriptInput{cwd: command.Cwd, source: body})
			}
		}
	}

	return false, nil
}

func scriptBody(
	ctx context.Context,
	cwd string,
	words []shelldecomp.Word,
	flag string,
	limit int,
	seen map[string]bool,
) (string, error) {
	for index, word := range words {
		if !word.Resolvable {
			return "", nil
		}

		if word.Kind == shelldecomp.WordKindFlag {
			if word.Value == flag || (len(flag) == 2 && strings.HasPrefix(word.Value, "-") &&
				!strings.HasPrefix(word.Value, "--") && strings.Contains(word.Value, flag[1:])) {
				return inlineSource(words[index+1:], limit)
			}

			continue
		}

		path := resolvePath(cwd, word.Value)
		if seen[path] {
			return "", nil
		}

		seen[path] = true

		return inspectionSource(ctx, path, limit)
	}

	return "", nil
}

func inlineSource(words []shelldecomp.Word, limit int) (string, error) {
	if len(words) == 0 || !words[0].Resolvable {
		return "", nil
	}

	if len(words[0].Value) > limit {
		return "", errInspectionLimit
	}

	return words[0].Value, nil
}
