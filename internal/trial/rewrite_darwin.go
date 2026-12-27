package trial

import (
	"path/filepath"
	"strings"
)

// folderChange replaces the path of one folder with another path.
type folderChange struct {
	from string
	to   string
	// keep reports a path below the folder that must not change.
	keep func(path string) bool
}

// changeFolders replaces each folder at the start of a path.
//
// It reads the text once, and does not change a replacement again.
//
//   - With /a to /b, "ls /a/x" returns "ls /b/x".
//   - With /a to /b, "ls /ab /c/a" does not change.
func changeFolders(text string, changes []folderChange) string {
	var result strings.Builder

	for index := 0; index < len(text); {
		change, found := changeAt(text, index, changes)
		if !found {
			result.WriteByte(text[index])
			index++

			continue
		}

		result.WriteString(change.to)
		index += len(change.from)
	}

	return result.String()
}

func changeAt(text string, index int, changes []folderChange) (folderChange, bool) {
	if text[index] == filepath.Separator && (index == 0 || !isPathByte(text[index-1])) {
		for _, change := range changes {
			rest, found := strings.CutPrefix(text[index:], change.from)
			if !found || rest != "" && rest[0] != filepath.Separator && isPathByte(rest[0]) {
				continue
			}

			if change.keep == nil || !change.keep(change.from+firstComponent(rest)) {
				return change, true
			}
		}
	}

	return folderChange{from: "", to: "", keep: nil}, false
}

// firstComponent returns the separator and the name at the start of a path.
func firstComponent(path string) string {
	for index := 1; index < len(path); index++ {
		if path[index] == filepath.Separator || !isPathByte(path[index]) {
			return path[:index]
		}
	}

	return path
}

func isPathByte(value byte) bool {
	return value >= 'a' && value <= 'z' || value >= 'A' && value <= 'Z' ||
		value >= '0' && value <= '9' || strings.IndexByte("/._-", value) >= 0
}
