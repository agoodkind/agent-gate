// Package starlark evaluates sandboxed Starlark rule conditions in-process.
package starlark

import (
	"errors"
	"fmt"
	"strings"

	"go.starlark.net/starlark"
	"go.starlark.net/syntax"
)

const (
	defaultMaxSteps     uint64 = 50000
	defaultMaxReadBytes int64  = 262144
	eventDictFieldCount        = 9
	checkFunctionName          = "check"
	resultGlobalName           = "result"
	dictKeyMatch               = "match"
	dictKeyMessage             = "message"
	dictKeyOutput              = "output"
)

var errUnsupportedResultType = errors.New("unsupported starlark result type")

// Input carries the event data exposed to a Starlark condition as the `event`
// dictionary.
type Input struct {
	Event                string
	System               string
	ToolName             string
	Rule                 string
	Command              string
	CWD                  string
	Prompt               string
	LastAssistantMessage string
	Fields               map[string]string
}

// Options configures Starlark compilation and sandbox resource limits.
type Options struct {
	Filename     string
	Source       string
	MaxSteps     uint64
	MaxReadBytes int64
}

// Verdict represents the interpreted outcome of one Starlark evaluation.
type Verdict struct {
	Match   bool
	Message string
	Output  string
	Err     error
}

// Evaluate runs a sandboxed Starlark script against input and returns its
// verdict.
//
// Scripts can either assign a top-level `result` variable or define a
// `check(event)` function. Supported result values are bool, string, list of
// strings, None, or a dict with `match`, `message`, and `output` keys.
//
// Example verdict:
//
//	{Match: true, Message: "missing heading", Output: "missing heading"}
func Evaluate(input Input, options Options) Verdict {
	maxSteps := options.MaxSteps
	if maxSteps == 0 {
		maxSteps = defaultMaxSteps
	}

	maxReadBytes := options.MaxReadBytes
	if maxReadBytes <= 0 {
		maxReadBytes = defaultMaxReadBytes
	}

	filename := options.Filename
	if filename == "" {
		filename = "rule.star"
	}

	thread := &starlark.Thread{
		Name:  filename,
		Print: func(_ *starlark.Thread, _ string) {},
	}
	thread.SetMaxExecutionSteps(maxSteps)

	eventDict := buildEventDict(input)
	predeclared := buildBuiltins(input.CWD, maxReadBytes)
	predeclared["event"] = eventDict

	fileOptions := &syntax.FileOptions{
		Set:               true,
		While:             true,
		TopLevelControl:   true,
		GlobalReassign:    true,
		LoadBindsGlobally: false,
		Recursion:         false,
	}

	globals, err := starlark.ExecFileOptions(
		fileOptions,
		thread,
		filename,
		options.Source,
		predeclared,
	)
	if err != nil {
		return Verdict{
			Match:   false,
			Message: "",
			Output:  "",
			Err:     fmt.Errorf("exec starlark %q: %w", filename, err),
		}
	}

	var value starlark.Value = starlark.None
	if checkVal, ok := globals[checkFunctionName]; ok {
		if callable, isCallable := checkVal.(starlark.Callable); isCallable {
			calledVal, callErr := starlark.Call(thread, callable, starlark.Tuple{eventDict}, nil)
			if callErr != nil {
				return Verdict{
					Match:   false,
					Message: "",
					Output:  "",
					Err:     fmt.Errorf("call check in starlark %q: %w", filename, callErr),
				}
			}

			value = calledVal
		}
	} else if resultVal, ok := globals[resultGlobalName]; ok {
		value = resultVal
	}

	return interpretResult(value)
}

func interpretResult(value starlark.Value) Verdict {
	switch typed := value.(type) {
	case starlark.NoneType:
		return Verdict{Match: false, Message: "", Output: "", Err: nil}
	case starlark.Bool:
		return Verdict{Match: bool(typed), Message: "", Output: "", Err: nil}
	case starlark.String:
		text := string(typed)
		if text == "" {
			return Verdict{Match: false, Message: "", Output: "", Err: nil}
		}

		return Verdict{Match: true, Message: text, Output: text, Err: nil}
	case *starlark.List:
		return interpretListResult(typed)
	case *starlark.Dict:
		return interpretDictResult(typed)
	default:
		return Verdict{
			Match:   false,
			Message: "",
			Output:  "",
			Err:     fmt.Errorf("%w: %s", errUnsupportedResultType, value.Type()),
		}
	}
}

func interpretListResult(items *starlark.List) Verdict {
	if items.Len() == 0 {
		return Verdict{Match: false, Message: "", Output: "", Err: nil}
	}

	lines := make([]string, 0, items.Len())
	bullets := make([]string, 0, items.Len())

	for index := range items.Len() {
		item := items.Index(index)

		var text string
		if strVal, ok := item.(starlark.String); ok {
			text = string(strVal)
		} else {
			text = item.String()
		}

		if text == "" {
			continue
		}

		lines = append(lines, text)
		bullets = append(bullets, "- "+text)
	}

	if len(lines) == 0 {
		return Verdict{Match: false, Message: "", Output: "", Err: nil}
	}

	return Verdict{
		Match:   true,
		Message: strings.Join(bullets, "\n"),
		Output:  strings.Join(lines, "\n"),
		Err:     nil,
	}
}

func interpretDictResult(dict *starlark.Dict) Verdict {
	match := false
	message := ""
	output := ""

	if rawMatch, found, err := dict.Get(starlark.String(dictKeyMatch)); err == nil && found {
		match = bool(rawMatch.Truth())
	}

	if rawMsg, found, err := dict.Get(starlark.String(dictKeyMessage)); err == nil && found {
		if strVal, ok := rawMsg.(starlark.String); ok {
			message = string(strVal)
		}
	}

	if rawOut, found, err := dict.Get(starlark.String(dictKeyOutput)); err == nil && found {
		if strVal, ok := rawOut.(starlark.String); ok {
			output = string(strVal)
		}
	}

	if output == "" && message != "" {
		output = message
	}

	if message == "" && output != "" {
		message = output
	}

	return Verdict{Match: match, Message: message, Output: output, Err: nil}
}

func buildEventDict(input Input) *starlark.Dict {
	eventDict := starlark.NewDict(eventDictFieldCount)
	_ = eventDict.SetKey(starlark.String("event"), starlark.String(input.Event))
	_ = eventDict.SetKey(starlark.String("system"), starlark.String(input.System))
	_ = eventDict.SetKey(starlark.String("tool_name"), starlark.String(input.ToolName))
	_ = eventDict.SetKey(starlark.String("rule"), starlark.String(input.Rule))
	_ = eventDict.SetKey(starlark.String("command"), starlark.String(input.Command))
	_ = eventDict.SetKey(starlark.String("cwd"), starlark.String(input.CWD))
	_ = eventDict.SetKey(starlark.String("prompt"), starlark.String(input.Prompt))
	_ = eventDict.SetKey(
		starlark.String("last_assistant_message"),
		starlark.String(input.LastAssistantMessage),
	)

	fieldsDict := starlark.NewDict(len(input.Fields))
	for key, val := range input.Fields {
		_ = fieldsDict.SetKey(starlark.String(key), starlark.String(val))
	}

	_ = eventDict.SetKey(starlark.String("fields"), fieldsDict)

	return eventDict
}
