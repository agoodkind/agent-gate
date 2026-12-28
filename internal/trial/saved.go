package trial

import (
	"fmt"
	"io/fs"
	"os"
	"slices"

	lru "github.com/hashicorp/golang-lru/v2"
)

// maximumSavedIndexes is the number of project combinations to keep.
const maximumSavedIndexes = 16

// credentialFile is a file that a source selects, before the read.
type credentialFile struct {
	path string
	info fs.FileInfo
}

// unchanged reports that both values describe one file with the same contents.
func (file credentialFile) unchanged(other credentialFile) bool {
	return file.path == other.path && os.SameFile(file.info, other.info) &&
		file.info.Size() == other.info.Size() &&
		file.info.ModTime().Equal(other.info.ModTime())
}

// savedIndex is an index with the files of each source that it was built from.
type savedIndex struct {
	files [][]credentialFile
	index *credentialIndex
}

// savedIndexes avoids a read of every credential file for each command. New
// returns an error only for a size below one.
var savedIndexes, _ = lru.New[string, savedIndex](maximumSavedIndexes)

// readCredentials returns the index of the selected files. It reads them again
// after a change to one of them, and after a file appears or disappears.
func readCredentials(sources []CredentialSource, projects []string) *credentialIndex {
	files := make([][]credentialFile, 0, len(sources))
	for _, source := range sources {
		files = append(files, readableFiles(source.files(projects)))
	}

	key := fmt.Sprintf("%q %q", sources, projects)

	saved, found := savedIndexes.Get(key)
	if found && slices.EqualFunc(saved.files, files, sameFiles) {
		return saved.index
	}

	index := buildIndex(sources, files)
	savedIndexes.Add(key, savedIndex{files: files, index: index})

	return index
}

func sameFiles(first []credentialFile, second []credentialFile) bool {
	return slices.EqualFunc(first, second, credentialFile.unchanged)
}

// readableFiles returns the regular files that are small enough to read.
func readableFiles(paths []string) []credentialFile {
	files := make([]credentialFile, 0, len(paths))

	for _, path := range paths {
		info, err := os.Stat(path)
		if err == nil && info.Mode().IsRegular() && info.Size() <= maximumCredentialBytes {
			files = append(files, credentialFile{path: path, info: info})
		}
	}

	return files
}
