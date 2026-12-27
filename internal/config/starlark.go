package config

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"
	"strings"

	"go.starlark.net/syntax"
)

// Starlark execution and I/O limits.
const (
	DefaultStarlarkMaxSteps     uint64 = 50000
	MaxStarlarkMaxSteps         uint64 = 500000
	DefaultStarlarkMaxReadBytes int64  = 262144
	MaxStarlarkMaxReadBytes     int64  = 4194304
)

var (
	errStarlarkFieldsOutsideKind = errors.New(
		"script, script_file, max_steps, and max_read_bytes require kind=\"starlark\"",
	)
	errStarlarkScriptConflict = errors.New("script and script_file are mutually exclusive")
	errStarlarkScriptMissing  = errors.New("starlark condition requires script or script_file")
	errStarlarkScriptAbsPath  = errors.New("script_file must be relative to the config file")
	errStarlarkMaxStepsLimit  = errors.New("max_steps exceeds maximum")
	errStarlarkReadBytesLimit = errors.New("max_read_bytes exceeds maximum")
)

// StarlarkSource returns the resolved Starlark script body for a starlark
// condition.
//
// For inline scripts it returns the script text from config; for script_file
// conditions it returns the file contents loaded at configuration compile time.
//
// Example returned text:
//
//	"missing Problem heading"
func (c *Condition) StarlarkSource() string {
	return c.starlarkSource
}

// StarlarkFilename returns the logical filename used for Starlark diagnostics.
//
// Inline scripts report a synthetic rule filename, while script_file
// conditions report the configured relative path.
//
// Example returned filename:
//
//	"validators/pr-body.star"
func (c *Condition) StarlarkFilename() string {
	return c.starlarkFilename
}

func compileStarlarkConfig(
	log *slog.Logger,
	ruleName string,
	index int,
	condition *Condition,
	configDirectory string,
) error {
	hasStarlarkField := condition.Script != "" ||
		condition.ScriptFile != "" ||
		condition.MaxSteps != 0 ||
		condition.MaxReadBytes != 0

	if ConditionKind(condition.Kind) != ConditionKindStarlark {
		if hasStarlarkField {
			log.Error(
				"invalid starlark fields on non-starlark condition",
				"rule",
				ruleName,
				"condition_index",
				index,
				"err",
				errStarlarkFieldsOutsideKind,
			)

			return fmt.Errorf(
				"rule %q condition %d: %w",
				ruleName,
				index,
				errStarlarkFieldsOutsideKind,
			)
		}

		return nil
	}

	if err := validateStarlarkLimits(log, ruleName, index, condition); err != nil {
		return err
	}

	source, filename, err := loadStarlarkSource(log, ruleName, index, condition, configDirectory)
	if err != nil {
		return err
	}

	parseOptions := syntax.FileOptions{
		Set:               true,
		While:             true,
		TopLevelControl:   true,
		GlobalReassign:    true,
		LoadBindsGlobally: false,
		Recursion:         false,
	}

	if _, parseErr := parseOptions.Parse(filename, source, 0); parseErr != nil {
		log.Error(
			"parse starlark condition failed",
			"rule",
			ruleName,
			"condition_index",
			index,
			"filename",
			filename,
			"err",
			parseErr,
		)

		return fmt.Errorf(
			"rule %q condition %d: parse starlark %q: %w",
			ruleName,
			index,
			filename,
			parseErr,
		)
	}

	condition.starlarkSource = source
	condition.starlarkFilename = filename

	return nil
}

func validateStarlarkLimits(
	log *slog.Logger,
	ruleName string,
	index int,
	condition *Condition,
) error {
	if condition.Script != "" && condition.ScriptFile != "" {
		log.Error(
			"conflicting starlark script fields",
			"rule",
			ruleName,
			"condition_index",
			index,
			"err",
			errStarlarkScriptConflict,
		)

		return fmt.Errorf("rule %q condition %d: %w", ruleName, index, errStarlarkScriptConflict)
	}

	if condition.Script == "" && condition.ScriptFile == "" {
		log.Error(
			"missing starlark script source",
			"rule",
			ruleName,
			"condition_index",
			index,
			"err",
			errStarlarkScriptMissing,
		)

		return fmt.Errorf("rule %q condition %d: %w", ruleName, index, errStarlarkScriptMissing)
	}

	if condition.MaxSteps == 0 {
		condition.MaxSteps = DefaultStarlarkMaxSteps
	} else if condition.MaxSteps > MaxStarlarkMaxSteps {
		log.Error(
			"starlark max_steps exceeds limit",
			"rule",
			ruleName,
			"condition_index",
			index,
			"max_steps",
			condition.MaxSteps,
			"err",
			errStarlarkMaxStepsLimit,
		)

		return fmt.Errorf(
			"rule %q condition %d: %w (%d)",
			ruleName,
			index,
			errStarlarkMaxStepsLimit,
			MaxStarlarkMaxSteps,
		)
	}

	if condition.MaxReadBytes == 0 {
		condition.MaxReadBytes = DefaultStarlarkMaxReadBytes
	} else if condition.MaxReadBytes < 0 || condition.MaxReadBytes > MaxStarlarkMaxReadBytes {
		log.Error(
			"starlark max_read_bytes exceeds limit",
			"rule",
			ruleName,
			"condition_index",
			index,
			"max_read_bytes",
			condition.MaxReadBytes,
			"err",
			errStarlarkReadBytesLimit,
		)

		return fmt.Errorf(
			"rule %q condition %d: %w (%d)",
			ruleName,
			index,
			errStarlarkReadBytesLimit,
			MaxStarlarkMaxReadBytes,
		)
	}

	return nil
}

func loadStarlarkSource(
	log *slog.Logger,
	ruleName string,
	index int,
	condition *Condition,
	configDirectory string,
) (string, string, error) {
	if condition.Script != "" {
		filename := fmt.Sprintf("%s.cond%d.star", ruleName, index)

		return condition.Script, filename, nil
	}

	if filepath.IsAbs(condition.ScriptFile) {
		log.Error(
			"starlark script_file must be relative",
			"rule",
			ruleName,
			"condition_index",
			index,
			"script_file",
			condition.ScriptFile,
			"err",
			errStarlarkScriptAbsPath,
		)

		return "", "", fmt.Errorf(
			"rule %q condition %d: %w",
			ruleName,
			index,
			errStarlarkScriptAbsPath,
		)
	}

	cleanRel := filepath.Clean(condition.ScriptFile)
	resolved := filepath.Join(configDirectory, cleanRel)

	contents, err := os.ReadFile(resolved)
	if err != nil {
		log.Error(
			"read starlark script_file failed",
			"rule",
			ruleName,
			"condition_index",
			index,
			"path",
			resolved,
			"err",
			err,
		)

		return "", "", fmt.Errorf(
			"rule %q condition %d: read script_file %q: %w",
			ruleName,
			index,
			condition.ScriptFile,
			err,
		)
	}

	if strings.TrimSpace(string(contents)) == "" {
		log.Error(
			"empty starlark script_file",
			"rule",
			ruleName,
			"condition_index",
			index,
			"path",
			resolved,
			"err",
			errStarlarkScriptMissing,
		)

		return "", "", fmt.Errorf(
			"rule %q condition %d: %w",
			ruleName,
			index,
			errStarlarkScriptMissing,
		)
	}

	return string(contents), cleanRel, nil
}
