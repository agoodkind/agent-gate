package trial

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"hash/maphash"
	"io"
	"io/fs"
	"log/slog"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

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
	// base64Group is the number of bytes that one group of base64 text encodes.
	base64Group = 3
	// maximumCredentialFiles and maximumCredentialBytes limit the files to read.
	maximumCredentialFiles = 1000
	maximumCredentialBytes = 256 << 10
	// maximumOutput is the size of the output or upload that a trial checks.
	maximumOutput = 4 << 20
	// outputWait is the time to read the rest of the output after the command
	// ends.
	outputWait = 300 * time.Millisecond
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
}

// readCredentials reads the selected files. It skips a file that it cannot
// read.
func readCredentials(sources []CredentialSource, projects []string) *credentialIndex {
	index := &credentialIndex{
		seed:   maphash.MakeSeed(),
		key:    make([]byte, keyLength),
		starts: map[uint64][]fingerprint{},
	}
	_, _ = rand.Read(index.key)

	for _, source := range sources {
		pattern, err := regex.Compile(source.Pattern)
		if err != nil {
			slog.Error("compile credential pattern failed", "err", err)

			continue
		}

		for _, path := range source.files(projects) {
			index.addFile(path, pattern)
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
	info, err := os.Stat(path)
	if err != nil || !info.Mode().IsRegular() || info.Size() > maximumCredentialBytes {
		return
	}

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
		entry := fingerprint{length: len(form), digest: index.digest(form), source: source}

		if !slices.Contains(index.starts[start], entry) {
			index.starts[start] = append(index.starts[start], entry)
		}
	}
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

// finish returns the kept output. The command and its processes already ended.
func (output *outputReader) finish() []byte {
	_ = output.write.Close()
	_ = output.read.SetReadDeadline(time.Now().Add(outputWait))

	return <-output.done
}

// outputReader reads the output of a command and keeps the first part.
type outputReader struct {
	read  *os.File
	write *os.File
	done  chan []byte
}

func newOutputReader() (*outputReader, error) {
	read, write, err := os.Pipe()
	if err != nil {
		slog.Error("open trial output failed", "err", err)

		return nil, fmt.Errorf("open trial output: %w", err)
	}

	output := &outputReader{read: read, write: write, done: make(chan []byte, 1)}

	go func() {
		defer func() {
			if cause := recover(); cause != nil {
				slog.Error("read trial output panicked", "err", cause)
			}
		}()

		var content bytes.Buffer

		_, _ = io.Copy(&content, io.LimitReader(read, maximumOutput))
		output.done <- content.Bytes()

		// The command must not wait for a full pipe.
		_, _ = io.Copy(io.Discard, read)
		_ = read.Close()
	}()

	return output, nil
}
