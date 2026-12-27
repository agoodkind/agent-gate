package gitbranch

import (
	"path/filepath"
	"strings"

	"github.com/go-git/go-git/v5/plumbing/format/gitignore"
)

// IgnoredFolders finds the folders that the ignore files of a checkout exclude.
// It does not read the ignore file in the settings of the user.
type IgnoredFolders struct {
	root     string
	patterns []gitignore.Pattern
}

// NewIgnoredFolders reads the ignore files at the root of a checkout.
//
// It returns an error for an ignore file that it cannot read.
//
// Example folders:
//
//	Folders{
//		Root:    "/work/app",
//		Private: "/work/app/.git",
//		Shared:  "/work/app/.git",
//	}
func NewIgnoredFolders(folders Folders) (*IgnoredFolders, error) {
	ignored := &IgnoredFolders{root: folders.Root, patterns: nil}

	for _, file := range []string{
		filepath.Join(folders.Shared, "info", "exclude"),
		filepath.Join(folders.Root, ".gitignore"),
	} {
		if err := appendPatterns(&ignored.patterns, file, nil); err != nil {
			return nil, err
		}
	}

	return ignored, nil
}

// Contains reports whether the ignore files exclude a folder.
//
// The caller must ask about a folder before the folders inside it. For a folder
// that is not ignored, the function also reads the ignore file inside it.
//
//   - build returns true when the ignore file at the root has the line build/.
//   - A folder outside the checkout returns false.
func (ignored *IgnoredFolders) Contains(folder string) (bool, error) {
	relative, found := strings.CutPrefix(folder, ignored.root+string(filepath.Separator))
	if !found {
		return false, nil
	}

	parts := strings.Split(filepath.ToSlash(relative), "/")
	if gitignore.NewMatcher(ignored.patterns).Match(parts, true) {
		return true, nil
	}

	return false, appendPatterns(&ignored.patterns, filepath.Join(folder, ".gitignore"), parts)
}
