package starlark

import (
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"go.starlark.net/starlark"

	"goodkind.io/agent-gate/internal/rules/concerns/shellparse"
	"goodkind.io/gksyntax/markdown"
	"goodkind.io/gksyntax/shelldecomp"
)

const (
	twoArgCount          = 2
	headingDictFieldSize = 2
	linkDictFieldSize    = 3
)

var errFlagListItemNotString = errors.New("flag_values expects a list of strings")

type builtinFunc = func(
	*starlark.Thread,
	*starlark.Builtin,
	starlark.Tuple,
	[]starlark.Tuple,
) (starlark.Value, error)

func buildBuiltins(cwd string, maxReadBytes int64) starlark.StringDict {
	return starlark.StringDict{
		"read_file": starlark.NewBuiltin(
			"read_file",
			makeReadFileBuiltin(cwd, maxReadBytes),
		),
		"file_exists":       starlark.NewBuiltin("file_exists", makeFileExistsBuiltin(cwd)),
		"home_dir":          starlark.NewBuiltin("home_dir", makeHomeDirBuiltin()),
		"flag_values":       starlark.NewBuiltin("flag_values", makeFlagValuesBuiltin(cwd)),
		"strip_code_blocks": starlark.NewBuiltin("strip_code_blocks", makeStripCodeBlocksBuiltin()),
		"strip_frontmatter": starlark.NewBuiltin(
			"strip_frontmatter",
			makeStripFrontmatterBuiltin(),
		),
		"markdown_headings": starlark.NewBuiltin(
			"markdown_headings",
			makeMarkdownHeadingsBuiltin(),
		),
		"markdown_links": starlark.NewBuiltin("markdown_links", makeMarkdownLinksBuiltin()),
		"regex_match":    starlark.NewBuiltin("regex_match", makeRegexMatchBuiltin()),
		"regex_find_all": starlark.NewBuiltin("regex_find_all", makeRegexFindAllBuiltin()),
	}
}

func resolveLocalPath(rawPath string, cwd string) string {
	expanded := rawPath
	if expanded == "~" || strings.HasPrefix(expanded, "~/") {
		if home, err := os.UserHomeDir(); err == nil && home != "" {
			if expanded == "~" {
				expanded = home
			} else {
				expanded = filepath.Join(home, expanded[2:])
			}
		}
	}

	if filepath.IsAbs(expanded) || cwd == "" {
		return filepath.Clean(expanded)
	}

	return filepath.Clean(filepath.Join(cwd, expanded))
}

func makeReadFileBuiltin(cwd string, maxReadBytes int64) builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var rawPath string
		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			1,
			&rawPath,
		); err != nil {
			slog.Warn("starlark read_file invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		resolved := resolveLocalPath(rawPath, cwd)

		file, err := os.Open(resolved)
		if err != nil {
			return starlark.None, nil
		}

		defer func() { _ = file.Close() }()

		limited := io.LimitReader(file, maxReadBytes+1)
		data, readErr := io.ReadAll(limited)
		if readErr != nil || int64(len(data)) > maxReadBytes {
			return starlark.None, nil
		}

		return starlark.String(string(data)), nil
	}
}

func makeFileExistsBuiltin(cwd string) builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var rawPath string
		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			1,
			&rawPath,
		); err != nil {
			slog.Warn("starlark file_exists invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		resolved := resolveLocalPath(rawPath, cwd)
		info, statErr := os.Stat(resolved)
		exists := statErr == nil && !info.IsDir()

		return starlark.Bool(exists), nil
	}
}

func makeHomeDirBuiltin() builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		if err := starlark.UnpackPositionalArgs(builtin.Name(), args, kwargs, 0); err != nil {
			slog.Warn("starlark home_dir invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		home, homeErr := os.UserHomeDir()
		if homeErr != nil {
			home = ""
		}

		return starlark.String(home), nil
	}
}

func makeFlagValuesBuiltin(cwd string) builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var commandText string
		var flagsList *starlark.List

		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			twoArgCount,
			&commandText,
			&flagsList,
		); err != nil {
			slog.Warn("starlark flag_values invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		flagSet := make(map[string]struct{}, flagsList.Len())
		for index := range flagsList.Len() {
			strVal, ok := flagsList.Index(index).(starlark.String)
			if !ok {
				return nil, errFlagListItemNotString
			}

			flagSet[string(strVal)] = struct{}{}
		}

		home, err := os.UserHomeDir()
		if err != nil {
			home = cwd
		}

		decomp := shellparse.Parse(commandText, cwd, home)

		var values []starlark.Value

		for _, simple := range decomp.Commands() {
			cmdArgs := simple.Args
			for idx := 0; idx < len(cmdArgs); idx++ {
				word := wordText(cmdArgs[idx])
				if _, ok := flagSet[word]; ok && idx+1 < len(cmdArgs) {
					values = append(values, starlark.String(wordText(cmdArgs[idx+1])))
					idx++

					continue
				}

				for flagName := range flagSet {
					if after, found := strings.CutPrefix(word, flagName+"="); found {
						values = append(values, starlark.String(after))

						break
					}
				}
			}
		}

		return starlark.NewList(values), nil
	}
}

func wordText(word shelldecomp.Word) string {
	if word.Resolvable && word.Value != "" {
		return word.Value
	}

	return word.Text
}

func makeStripCodeBlocksBuiltin() builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var text string
		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			1,
			&text,
		); err != nil {
			slog.Warn("starlark strip_code_blocks invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		return starlark.String(markdown.StripCodeBlocks(text)), nil
	}
}

func makeStripFrontmatterBuiltin() builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var text string
		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			1,
			&text,
		); err != nil {
			slog.Warn("starlark strip_frontmatter invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		body, frontmatter, hasFrontmatter := markdown.StripFrontmatter(text)

		return starlark.Tuple{
			starlark.String(body),
			starlark.String(frontmatter),
			starlark.Bool(hasFrontmatter),
		}, nil
	}
}

func makeMarkdownHeadingsBuiltin() builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var text string
		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			1,
			&text,
		); err != nil {
			slog.Warn("starlark markdown_headings invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		headings := markdown.Headings(text)
		items := make([]starlark.Value, 0, len(headings))

		for _, heading := range headings {
			entry := starlark.NewDict(headingDictFieldSize)
			_ = entry.SetKey(starlark.String("level"), starlark.MakeInt(heading.Level))
			_ = entry.SetKey(starlark.String("text"), starlark.String(heading.Text))
			items = append(items, entry)
		}

		return starlark.NewList(items), nil
	}
}

func makeMarkdownLinksBuiltin() builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var text string
		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			1,
			&text,
		); err != nil {
			slog.Warn("starlark markdown_links invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		links := markdown.Links(text)
		items := make([]starlark.Value, 0, len(links))

		for _, link := range links {
			entry := starlark.NewDict(linkDictFieldSize)
			_ = entry.SetKey(starlark.String("text"), starlark.String(link.Text))
			_ = entry.SetKey(starlark.String("destination"), starlark.String(link.Destination))
			_ = entry.SetKey(starlark.String("has_inline_code"), starlark.Bool(link.HasInlineCode))
			items = append(items, entry)
		}

		return starlark.NewList(items), nil
	}
}

func makeRegexMatchBuiltin() builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var pattern string
		var text string

		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			twoArgCount,
			&pattern,
			&text,
		); err != nil {
			slog.Warn("starlark regex_match invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		compiled, err := regexp.Compile(pattern)
		if err != nil {
			slog.Warn("starlark regex_match compile failed", "pattern", pattern, "err", err)

			return nil, fmt.Errorf("regex_match compile %q: %w", pattern, err)
		}

		return starlark.Bool(compiled.MatchString(text)), nil
	}
}

func makeRegexFindAllBuiltin() builtinFunc {
	return func(
		_ *starlark.Thread,
		builtin *starlark.Builtin,
		args starlark.Tuple,
		kwargs []starlark.Tuple,
	) (starlark.Value, error) {
		var pattern string
		var text string

		if err := starlark.UnpackPositionalArgs(
			builtin.Name(),
			args,
			kwargs,
			twoArgCount,
			&pattern,
			&text,
		); err != nil {
			slog.Warn("starlark regex_find_all invalid args", "err", err)

			return nil, fmt.Errorf("unpack %s args: %w", builtin.Name(), err)
		}

		compiled, err := regexp.Compile(pattern)
		if err != nil {
			slog.Warn("starlark regex_find_all compile failed", "pattern", pattern, "err", err)

			return nil, fmt.Errorf("regex_find_all compile %q: %w", pattern, err)
		}

		matches := compiled.FindAllStringSubmatch(text, -1)
		items := make([]starlark.Value, 0, len(matches))

		for _, match := range matches {
			if len(match) > 1 {
				items = append(items, starlark.String(match[1]))
			} else if len(match) == 1 {
				items = append(items, starlark.String(match[0]))
			}
		}

		return starlark.NewList(items), nil
	}
}
