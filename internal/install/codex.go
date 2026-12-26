package installer

import (
	"fmt"
	"log/slog"
	"maps"
	"slices"
	"strings"

	"github.com/pelletier/go-toml/v2"
)

const (
	codexHookTablePrefix  = "[[hooks."
	codexHookTableSuffix  = "]]"
	codexHookCommandTable = ".hooks"
)

// codexTable is one TOML table of a Codex configuration: its header line and
// every line up to the next header. The lines before the first header have an
// empty header.
type codexTable struct {
	header string
	lines  []string
}

// codexHookGroup is one [[hooks.EVENT]] table with the tables nested in it.
type codexHookGroup struct {
	event    string
	tables   []codexTable
	matcher  string
	commands []string
}

// codexHooksCurrent reports whether content already contains exactly the hooks
// of template. Other settings on those hooks do not count as a difference.
// Codex stores an approval for each hook by its position, and a current file
// must therefore stay unchanged.
func codexHooksCurrent(content string, template string) (bool, error) {
	wantedCommands := make(map[string]bool)
	wanted, err := selectCodexHooks(
		template,
		func(command string) bool {
			wantedCommands[command] = true

			return true
		},
	)
	if err != nil {
		return false, err
	}

	installed, err := selectCodexHooks(
		content,
		func(command string) bool {
			return wantedCommands[command] || isAgentGateCommand(command)
		},
	)
	if err != nil {
		return false, err
	}

	return maps.EqualFunc(installed, wanted, slices.Equal), nil
}

// selectCodexHooks returns the matcher and commands of each group with a
// selected command, by event name.
func selectCodexHooks(content string, selected func(string) bool) (map[string][]string, error) {
	hooks := make(map[string][]string)
	tables := splitCodexTables(splitLines(content))

	for index := 0; index < len(tables); {
		group, next, err := readCodexHookGroup(tables, index)
		if err != nil {
			return nil, err
		}

		index = next
		if slices.ContainsFunc(group.commands, selected) {
			description := fmt.Sprintf("%q %q", group.matcher, group.commands)
			hooks[group.event] = append(hooks[group.event], description)
		}
	}

	return hooks, nil
}

// removeCodexHooks removes the Agent Gate hooks and the managed block markers.
// Every other table stays, including a table inside the managed block, because
// Codex writes its hook approvals there.
func removeCodexHooks(content string) (string, error) {
	tables := splitCodexTables(removeCodexMarkers(splitLines(content)))
	var output []string

	for index := 0; index < len(tables); {
		group, next, err := readCodexHookGroup(tables, index)
		if err != nil {
			return "", err
		}

		if group.event == "" {
			output = append(output, tables[index].lines...)
		} else {
			output = append(output, group.withoutAgentGate()...)
		}

		index = next
	}

	return joinLines(output), nil
}

// removeCodexMarkers removes the managed block markers and the lines between
// the start marker and the first table of the block.
func removeCodexMarkers(lines []string) []string {
	var output []string
	beforeFirstTable := false

	for _, line := range lines {
		switch {
		case line == codexManagedBlockStart:
			beforeFirstTable = true

			continue
		case line == codexManagedBlockEnd:
			beforeFirstTable = false

			continue
		case isTOMLHeader(line):
			beforeFirstTable = false
		}

		if !beforeFirstTable {
			output = append(output, line)
		}
	}

	return output
}

// splitCodexTables splits lines at table headers. A line inside a multiline
// string is not a header.
func splitCodexTables(lines []string) []codexTable {
	tables := []codexTable{{header: "", lines: nil}}
	stringDelimiter := ""

	for _, line := range lines {
		if stringDelimiter == "" && isTOMLHeader(line) {
			header := strings.TrimSpace(stripTOMLComment(line))
			tables = append(tables, codexTable{header: header, lines: nil})
		}

		stringDelimiter = openMultilineString(line, stringDelimiter)
		last := &tables[len(tables)-1]
		last.lines = append(last.lines, line)
	}

	return tables
}

// openMultilineString returns the delimiter of the multiline string that is
// still open after line, given the one that was open before it.
func openMultilineString(line string, open string) string {
	for _, delimiter := range []string{`"""`, "'''"} {
		if open != "" && open != delimiter {
			continue
		}

		if strings.Count(line, delimiter)%2 == 0 {
			continue
		}

		if open == delimiter {
			return ""
		}

		return delimiter
	}

	return open
}

// readCodexHookGroup reads the hook group that starts at index and returns the
// index after it. The group has an empty event when another table starts there.
func readCodexHookGroup(tables []codexTable, index int) (codexHookGroup, int, error) {
	none := codexHookGroup{event: "", tables: nil, matcher: "", commands: nil}
	event, found := codexHookEvent(tables[index].header)
	if !found {
		return none, index + 1, nil
	}

	next := index + 1
	for next < len(tables) &&
		strings.HasPrefix(strings.TrimLeft(tables[next].header, "["), "hooks."+event+".") {
		next++
	}

	group := codexHookGroup{
		event:    event,
		tables:   tables[index:next],
		matcher:  "",
		commands: nil,
	}
	var lines []string

	for _, table := range group.tables {
		lines = append(lines, table.lines...)
	}

	var parsed struct {
		Hooks map[string][]lifecycleCommandGroup `toml:"hooks"`
	}
	if err := toml.Unmarshal([]byte(joinLines(lines)), &parsed); err != nil {
		return none, next, logInstallError(
			"parse Codex hook failed",
			fmt.Errorf("parse Codex %s hook: %w", event, err),
			slog.String("event", event),
		)
	}

	for _, entry := range parsed.Hooks[event] {
		group.matcher = entry.Matcher
		for _, hook := range groupCommands(entry) {
			group.commands = append(group.commands, hook.Command)
		}
	}

	return group, next, nil
}

// codexHookEvent returns the event name of a [[hooks.EVENT]] header.
func codexHookEvent(header string) (string, bool) {
	name, found := strings.CutPrefix(header, codexHookTablePrefix)
	if !found {
		return "", false
	}

	name, found = strings.CutSuffix(name, codexHookTableSuffix)

	return name, found && name != "" && !strings.Contains(name, ".")
}

// withoutAgentGate returns the lines of a group after it removes the commands
// that run Agent Gate. It keeps comments that follow a removed table, because
// they belong to the next table.
func (group codexHookGroup) withoutAgentGate() []string {
	removeAll := len(group.commands) > 0
	for _, command := range group.commands {
		removeAll = removeAll && isAgentGateCommand(command)
	}

	commandHeader := codexHookTablePrefix + group.event + codexHookCommandTable + codexHookTableSuffix
	commandIndex := -1
	removing := removeAll
	var output []string

	for _, table := range group.tables {
		if !removeAll && table.header == commandHeader {
			commandIndex++
			removing = commandIndex < len(group.commands) &&
				isAgentGateCommand(group.commands[commandIndex])
		}

		if removing {
			output = append(output, trailingTOMLComments(table.lines)...)
		} else {
			output = append(output, table.lines...)
		}
	}

	return output
}

// trailingTOMLComments returns the comment lines at the end of a table.
func trailingTOMLComments(lines []string) []string {
	start := len(lines)

	for index := len(lines) - 1; index > 0; index-- {
		trimmed := strings.TrimSpace(lines[index])
		if strings.HasPrefix(trimmed, "#") {
			start = index
		} else if trimmed != "" {
			break
		}
	}

	return lines[start:]
}
