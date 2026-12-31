package trial

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"hash/maphash"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"goodkind.io/agent-gate/internal/regex"
)

const (
	// projectPart stands for each project folder at the start of a path.
	projectPart = "{project}"
	// everyFile at the end of a path selects all files below a folder.
	everyFile = "/**"
	// startLength is the number of bytes that the first lookup compares. A shorter
	// value is not a credential, because it can match ordinary text.
	startLength = 8
	keyLength   = 32
	// slotCount is the size of the table in credentialIndex, and slotShift keeps
	// that many values.
	slotCount = 1 << 18
	slotShift = 64 - 18
	slotBits  = 64
	// base64Group is the number of bytes that one group of base64 text encodes.
	base64Group = 3
	// maximumCredentialFiles and maximumCredentialBytes limit the files to read.
	maximumCredentialFiles = 1000
	maximumCredentialBytes = 256 << 10
)

// fingerprint identifies one form of a credential without its text.
type fingerprint struct {
	length int
	digest [sha256.Size]byte
	source string
}

// credentialIndex finds known credentials in text. It contains only keyed
// hashes, and the random keys exist only in memory.
type credentialIndex struct {
	seed   maphash.Seed
	key    []byte
	starts map[uint64][]fingerprint
	// possible has one bit for each value of slot. It rejects most positions
	// before the slower lookup in starts.
	possible [slotCount / slotBits]uint64
	mix      uint64
}

// buildIndex reads the files of each source. It skips a file that it cannot
// read.
func buildIndex(sources []CredentialSource, files [][]credentialFile) *credentialIndex {
	index := &credentialIndex{
		seed:     maphash.MakeSeed(),
		key:      make([]byte, keyLength),
		starts:   map[uint64][]fingerprint{},
		possible: [slotCount / slotBits]uint64{},
		// The multiplier must be odd to use every bit of the text.
		mix: maphash.Comparable(maphash.MakeSeed(), 0) | 1,
	}
	_, _ = rand.Read(index.key)

	for position, source := range sources {
		pattern, err := regex.Compile(source.Pattern)
		if err != nil {
			slog.Error("compile credential pattern failed", "err", err)

			continue
		}

		for _, file := range files[position] {
			index.addFile(file.path, pattern)
		}
	}

	return index
}

// files returns the files that Paths selects and Exclude does not.
func (source CredentialSource) files(projects []string) []string {
	var files []string

	add := func(path string) {
		excluded := slices.ContainsFunc(
			source.Exclude,
			func(name string) bool {
				matched, err := filepath.Match(name, filepath.Base(path))

				return err == nil && matched
			},
		)
		if !excluded && len(files) < maximumCredentialFiles && !slices.Contains(files, path) {
			files = append(files, path)
		}
	}

	for _, configured := range source.Paths {
		for _, path := range inProjects(configured, projects) {
			if folder, found := strings.CutSuffix(path, everyFile); found {
				_ = filepath.WalkDir(
					resolved(folder),
					func(file string, entry fs.DirEntry, err error) error {
						if err == nil && !entry.IsDir() {
							add(file)
						}

						return nil
					},
				)

				continue
			}

			matches, _ := filepath.Glob(path)
			for _, match := range matches {
				add(match)
			}
		}
	}

	return files
}

func inProjects(path string, projects []string) []string {
	rest, found := strings.CutPrefix(path, projectPart)
	if !found {
		return []string{path}
	}

	paths := make([]string, 0, len(projects))
	for _, project := range projects {
		paths = append(paths, project+rest)
	}

	return paths
}

func (index *credentialIndex) addFile(path string, pattern *regex.Regexp) {
	content, err := os.ReadFile(path)
	if err != nil {
		slog.Warn("read credential file failed", "path", path, "err", err)

		return
	}

	defer clear(content)

	text := string(content)
	for _, span := range pattern.FindAllStringGroupIndex(text, -1, 1) {
		index.add(content[span[0]:span[1]], path)
	}
}

// add saves the fingerprint of a value and of its common encodings.
func (index *credentialIndex) add(value []byte, source string) {
	if len(value) < startLength {
		return
	}

	forms := [][]byte{
		value,
		[]byte(hex.EncodeToString(value)),
		[]byte(strings.ToUpper(hex.EncodeToString(value))),
		[]byte(url.QueryEscape(string(value))),
	}

	// The base64 text of a value depends on its position in the encoded data. The
	// first and the last group can also depend on the bytes around the value.
	for skipped := range base64Group {
		whole := (len(value) - skipped) / base64Group * base64Group
		if whole <= 0 {
			continue
		}

		part := value[skipped : skipped+whole]
		forms = append(
			forms,
			[]byte(base64.RawStdEncoding.EncodeToString(part)),
			[]byte(base64.RawURLEncoding.EncodeToString(part)),
		)
	}

	for _, form := range forms {
		if len(form) < startLength {
			continue
		}

		start := index.start(form)
		slot := index.slot(form)
		index.possible[slot/slotBits] |= uint64(1) << (slot % slotBits)
		entry := fingerprint{length: len(form), digest: index.digest(form), source: source}

		if !slices.Contains(index.starts[start], entry) {
			index.starts[start] = append(index.starts[start], entry)
		}
	}
}

// slot returns a table position for the first bytes of a text.
func (index *credentialIndex) slot(text []byte) uint64 {
	return binary.LittleEndian.Uint64(text) * index.mix >> slotShift
}

func (index *credentialIndex) start(text []byte) uint64 {
	return maphash.Bytes(index.seed, text[:startLength])
}

func (index *credentialIndex) digest(text []byte) [sha256.Size]byte {
	sum := hmac.New(sha256.New, index.key)
	_, _ = sum.Write(text)

	return [sha256.Size]byte(sum.Sum(nil))
}

// find returns the files of the credentials that the text contains.
func (index *credentialIndex) find(text []byte) []string {
	if index == nil || len(index.starts) == 0 {
		return nil
	}

	var sources []string

	for position := 0; position+startLength <= len(text); position++ {
		slot := index.slot(text[position:])
		if index.possible[slot/slotBits]&(uint64(1)<<(slot%slotBits)) == 0 {
			continue
		}

		for _, entry := range index.starts[index.start(text[position:])] {
			end := position + entry.length
			if end <= len(text) && !slices.Contains(sources, entry.source) &&
				index.digest(text[position:end]) == entry.digest {
				sources = append(sources, entry.source)
			}
		}
	}

	return sources
}

// KnownValues finds known credentials in text without a trial.
type KnownValues struct {
	index  *credentialIndex
	caller *credentialIndex
}

// ReadKnownValues reads the files that the sources select. It keeps only keyed
// hashes in memory.
//
// The projects are the folders that the text {project} in a path stands for.
//
// Example source:
//
//	CredentialSource{
//		Paths:   []string{"{project}/.env"},
//		Exclude: nil,
//		Pattern: "TOKEN=(\\S+)",
//	}
func ReadKnownValues(sources []CredentialSource, projects []string) KnownValues {
	return KnownValues{index: readCredentials(sources, projects), caller: nil}
}

// Contains reports whether the text has a known credential, as plain text or in
// one of the encodings that a trial finds.
//
// It does not return the credential or its file.
//
//   - The output of a command that prints a known token returns true.
//   - "ordinary text" and an empty text return false.
func (known KnownValues) Contains(text []byte) bool {
	return len(known.find(text)) > 0
}

func (known KnownValues) find(text []byte) []string {
	return append(known.index.find(text), known.caller.find(text)...)
}

// resolved returns a path without symbolic links, or the same path when it
// does not exist.
func resolved(path string) string {
	result, err := filepath.EvalSymlinks(path)
	if err != nil {
		return path
	}

	return result
}
