package config

import (
	"errors"
	"fmt"
	"log/slog"
	"path/filepath"
	"slices"
	"strings"
)

// Values of TrialSkipCommand.Shows.
const (
	// TrialShowsText means that the output has only words of the command, numbers,
	// or object names.
	TrialShowsText = "text"
	// TrialShowsNames means that the output can also have names of files.
	TrialShowsNames = "names"
	// TrialShowsContents means that the output can also have the contents of the
	// files that the operands select.
	TrialShowsContents = "contents"
)

// Values of TrialSkipCommand.Operands.
const (
	TrialOperandsAny      = "any"
	TrialOperandsNone     = "none"
	TrialOperandsRequired = argumentRequired
)

var (
	errTrialSkipLimit = errors.New(
		"trial_policy.skip max_ms and max_file_mb must be more than zero",
	)
	errTrialSkipCommands = errors.New("trial_policy.skip requires commands with argv0")
	errTrialSkipShows    = errors.New("trial_policy.skip shows must be text, names, or contents")
	errTrialSkipOperands = errors.New("trial_policy.skip operands must be any, none, or required")
	errTrialSkipFile     = errors.New(
		"trial_policy.skip unchanged must have file name patterns without a folder",
	)
	errTrialSkipUnknown = errors.New(
		"trial_policy.skip arguments cannot use unknown_options = \"skip\"",
	)
)

// TrialSkip selects commands that run without a trial, because a check of their
// text and files shows that they cannot print a known credential.
type TrialSkip struct {
	// MaxMs is the longest time for the checks of one command.
	MaxMs int `toml:"max_ms"`
	// MaxFileMB is the size of the largest file to check.
	MaxFileMB int `toml:"max_file_mb"`
	// Commands lists the forms to check. Any other command has a trial.
	Commands []TrialSkipCommand `toml:"commands"`
}

// TrialSkipCommand is one form of a command, with what its output can show.
type TrialSkipCommand struct {
	// Argv0 lists program names. The command must use the same text.
	Argv0 []string `toml:"argv0"`
	// Arguments lists every option of the form. Any other option selects a trial.
	Arguments ArgumentSpec `toml:"arguments"`
	// Shows is text, names, or contents.
	Shows string `toml:"shows"`
	// Operands is any, none, or required.
	Operands string `toml:"operands"`
	// DefaultCWD checks the working folder when the command has no operands. A
	// recursive check always does this.
	DefaultCWD bool `toml:"default_cwd"`
	// Recursive also checks everything below a folder. RecursiveOptions does the
	// same only when the command has one of these options.
	Recursive        bool     `toml:"recursive"`
	RecursiveOptions []string `toml:"recursive_options"`
	// Tracked checks the names of the files that Git tracks, instead of the
	// operands. Untracked also checks the names of other files in the checkout,
	// except in ignored folders.
	Tracked   bool `toml:"tracked"`
	Untracked bool `toml:"untracked"`
	// SkipsHidden means that the command ignores hidden files and folders below a
	// folder. An operand can still select a hidden file.
	SkipsHidden bool `toml:"skips_hidden"`
	// Refs also checks the names of branches, tags, and worktrees.
	Refs bool `toml:"refs"`
	// Unchanged lists name patterns for files in the working folder of the
	// command, such as Makefile. The folder must have at least one of these files,
	// and each one must match the last commit. The comparison of names ignores
	// case, because a volume can do the same.
	//
	// Such a program runs code of the project. The check does not read that code,
	// and the output can show anything that the code prints.
	Unchanged []string `toml:"unchanged"`
}

func checkTrialSkip(skip *TrialSkip) error {
	if skip == nil {
		return nil
	}

	if skip.MaxMs <= 0 || skip.MaxFileMB <= 0 {
		return errTrialSkipLimit
	}

	if len(skip.Commands) == 0 {
		return errTrialSkipCommands
	}

	for index := range skip.Commands {
		if err := skip.Commands[index].check(); err != nil {
			slog.Error("invalid trial skip command", "command", index, "err", err)

			return fmt.Errorf("trial_policy.skip command %d: %w", index, err)
		}
	}

	return nil
}

func (command *TrialSkipCommand) check() error {
	if len(command.Argv0) == 0 || slices.Contains(command.Argv0, "") {
		return errTrialSkipCommands
	}

	shows := []string{TrialShowsText, TrialShowsNames, TrialShowsContents}
	if !slices.Contains(shows, command.Shows) {
		return errTrialSkipShows
	}

	operands := []string{TrialOperandsAny, TrialOperandsNone, TrialOperandsRequired}
	if !slices.Contains(operands, command.Operands) {
		return errTrialSkipOperands
	}

	if slices.ContainsFunc(command.Unchanged, invalidFileName) {
		return errTrialSkipFile
	}

	if command.Arguments.UnknownOptions == skipUnknownOptions {
		return errTrialSkipUnknown
	}

	if err := ValidateArgumentSpec(&command.Arguments); err != nil {
		slog.Error("invalid trial skip arguments", "err", err)

		return fmt.Errorf("arguments: %w", err)
	}

	return nil
}

func invalidFileName(pattern string) bool {
	_, err := filepath.Match(pattern, "")

	return err != nil || pattern == "" || strings.ContainsRune(pattern, filepath.Separator)
}
