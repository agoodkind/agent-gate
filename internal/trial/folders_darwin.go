package trial

import (
	"context"
	"errors"
	"fmt"
	"io/fs"
	"log/slog"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

const (
	folderPrefix = "trial-"
	folderMode   = 0o700
	// staleAge is the age of a folder that an earlier process did not delete.
	staleAge = time.Hour
	// removeAttempts allows for another program that adds a file, such as Finder.
	removeAttempts = 5
)

var errFolderTooLarge = errors.New("the folder is larger than the copy limit")

// systemTemporary lists the paths of the shared temporary folder.
var systemTemporary = []string{"/private/tmp", "/tmp"}

// folderCopy is one copied folder. Entries are the paths inside it before the
// command starts.
type folderCopy struct {
	source  string
	target  string
	entries []string
}

// workspace is the temporary folder of one trial.
type workspace struct {
	root      string
	home      string
	temporary string
	copies    []folderCopy
	bytes     int64
	files     int
	// recorder is nil when the trial does not record the network.
	recorder *recorder
	// output is nil when the trial discards the output of the command.
	output *outputReader
}

// authority returns the path of the certificate of the recorder.
func (space *workspace) authority() string {
	return filepath.Join(space.root, "authority.pem")
}

func newWorkspace(parent string) (*workspace, error) {
	if err := os.MkdirAll(parent, folderMode); err != nil {
		slog.Error("create trial folder failed", "err", err)

		return nil, fmt.Errorf("create trial folder: %w", err)
	}

	removeStale(parent)

	root, err := os.MkdirTemp(parent, folderPrefix)
	if err == nil {
		// The sandbox compares paths without symbolic links.
		root, err = filepath.EvalSymlinks(root)
	}

	if err != nil {
		slog.Error("create trial folder failed", "err", err)

		return nil, fmt.Errorf("create trial folder: %w", err)
	}

	space := &workspace{
		root:      root,
		home:      filepath.Join(root, "home"),
		temporary: filepath.Join(root, "tmp"),
		copies:    nil,
		bytes:     0,
		files:     0,
		recorder:  nil,
		output:    nil,
	}

	for _, folder := range []string{space.home, space.temporary} {
		if err := os.Mkdir(folder, folderMode); err != nil {
			slog.Error("create trial folder failed", "err", err)

			return nil, fmt.Errorf("create trial folder: %w", err)
		}
	}

	return space, nil
}

// removeStale deletes the folders that an earlier process left.
func removeStale(parent string) {
	entries, err := os.ReadDir(parent)
	if err != nil {
		return
	}

	for _, entry := range entries {
		info, err := entry.Info()
		if err == nil && entry.IsDir() && strings.HasPrefix(entry.Name(), folderPrefix) &&
			time.Since(info.ModTime()) > staleAge {
			removeFolder(filepath.Join(parent, entry.Name()))
		}
	}
}

func removeFolder(folder string) {
	var err error

	for range removeAttempts {
		if err = os.RemoveAll(folder); err == nil {
			return
		}

		allowWrites(folder)
	}

	slog.Warn("delete trial folder failed", "folder", folder, "err", err)
}

// allowWrites changes the mode of every folder, because a folder without write
// permission keeps its contents.
func allowWrites(folder string) {
	root, err := os.OpenRoot(folder)
	if err != nil {
		return
	}

	defer func() { _ = root.Close() }()

	_ = fs.WalkDir(
		root.FS(),
		".",
		func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr == nil && entry.IsDir() {
				_ = root.Chmod(path, folderMode)
			}

			return nil
		},
	)
}

// load copies the folders, and changes the paths in the copied scripts. It
// returns an error when it cannot copy Source. It skips another folder that is
// too large, and the command can then read the real folder and not change it.
func (space *workspace) load(ctx context.Context, request Request) error {
	if request.Source != "" {
		if err := space.add(ctx, request, request.Source); err != nil {
			return err
		}
	}

	for _, folder := range request.Folders {
		if space.overlaps(folder) {
			continue
		}

		if err := space.add(ctx, request, folder); err != nil {
			slog.WarnContext(ctx, "trial folder not copied", "folder", folder, "err", err)
		}
	}

	for _, script := range request.Scripts {
		if err := space.changeScript(script); err != nil {
			return err
		}
	}

	return nil
}

func (space *workspace) overlaps(folder string) bool {
	folder = resolved(folder)

	return slices.ContainsFunc(
		space.copies,
		func(item folderCopy) bool {
			return inside(item.source, folder) || inside(folder, item.source)
		},
	)
}

func inside(folder string, path string) bool {
	relative, err := filepath.Rel(folder, path)

	return err == nil && filepath.IsLocal(relative)
}

func (space *workspace) add(ctx context.Context, request Request, folder string) error {
	source := resolved(folder)

	entries, size, err := measure(
		ctx,
		source,
		request.MaxFiles-space.files,
		request.MaxBytes-space.bytes,
	)
	if err != nil {
		return err
	}

	target := filepath.Join(space.root, "copy"+strconv.Itoa(len(space.copies)))

	// A clone shares its data with the source until one of them changes. It needs
	// both folders on one volume.
	if unix.Clonefile(source, target, unix.CLONE_NOFOLLOW) != nil {
		files := limitedFiles{files: os.DirFS(source), check: ctx.Err}
		if err := os.CopyFS(target, files); err != nil {
			slog.ErrorContext(ctx, "copy trial source failed", "err", err)

			return fmt.Errorf("copy source folder: %w", err)
		}
	}

	space.files += len(entries)
	space.bytes += size
	space.copies = append(
		space.copies,
		folderCopy{source: source, target: target, entries: entries},
	)

	return nil
}

// limitedFiles stops a copy when check returns an error. A copy between two
// volumes can take longer than the trial.
type limitedFiles struct {
	files fs.FS
	check func() error
}

// Open opens a file when check allows it.
//
// A copy opens each file once, and the error of check then ends the copy.
//
// Example error text:
//
//	"copy stopped: context deadline exceeded"
func (limited limitedFiles) Open(name string) (fs.File, error) {
	if err := limited.check(); err != nil {
		slog.Warn("trial copy stopped", "err", err)

		return nil, fmt.Errorf("copy stopped: %w", err)
	}

	file, err := limited.files.Open(name)
	if err != nil {
		slog.Warn("open trial source file failed", "err", err)

		return nil, fmt.Errorf("open source file: %w", err)
	}

	return file, nil
}

// ReadLink returns the target of a symbolic link.
//
// It does not check whether the target exists.
//
// Example result:
//
//	"../shared/config"
func (limited limitedFiles) ReadLink(name string) (string, error) {
	target, err := fs.ReadLink(limited.files, name)
	if err != nil {
		slog.Warn("read trial source link failed", "err", err)

		return "", fmt.Errorf("read source link: %w", err)
	}

	return target, nil
}

// Lstat returns the facts of a file.
//
// It does not follow a symbolic link.
//
//   - A link to a folder returns the facts of the link.
//   - A missing file returns an error.
func (limited limitedFiles) Lstat(name string) (fs.FileInfo, error) {
	info, err := fs.Lstat(limited.files, name)
	if err != nil {
		slog.Warn("read trial source facts failed", "err", err)

		return nil, fmt.Errorf("read source facts: %w", err)
	}

	return info, nil
}

// measure returns the paths inside a folder and the size of its files.
func measure(
	ctx context.Context,
	folder string,
	maximumFiles int,
	maximumBytes int64,
) ([]string, int64, error) {
	var (
		entries []string
		size    int64
	)

	err := filepath.WalkDir(
		folder,
		func(path string, entry fs.DirEntry, walkErr error) error {
			if walkErr != nil {
				return walkErr
			}

			if entry.Type().IsRegular() {
				info, err := entry.Info()
				if err != nil {
					return fmt.Errorf("read file size: %w", err)
				}

				size += info.Size()
			}

			if path != folder {
				entries = append(entries, strings.TrimPrefix(path, folder+"/"))
			}

			if len(entries) > maximumFiles || size > maximumBytes {
				return errFolderTooLarge
			}

			return ctx.Err()
		},
	)
	if err != nil {
		slog.WarnContext(ctx, "trial source not measured", "folder", folder, "err", err)

		return nil, 0, fmt.Errorf("measure source folder: %w", err)
	}

	return entries, size, nil
}

// changeScript changes the paths in one copied script. A script outside every
// copied folder does not have a copy.
func (space *workspace) changeScript(script string) error {
	script = resolved(script)

	index := slices.IndexFunc(
		space.copies,
		func(item folderCopy) bool { return inside(item.source, script) },
	)
	if index < 0 {
		return nil
	}

	relative := strings.TrimPrefix(script, space.copies[index].source+"/")

	// A root does not follow a link that leaves the copy.
	folder, err := os.OpenRoot(space.copies[index].target)
	if err != nil {
		slog.Error("open trial copy failed", "err", err)

		return fmt.Errorf("open copy: %w", err)
	}

	defer func() { _ = folder.Close() }()

	content, err := folder.ReadFile(relative)
	if err != nil {
		slog.Error("read copied script failed", "err", err)

		return fmt.Errorf("read copied script: %w", err)
	}

	changed := space.changeText(string(content))
	if changed == string(content) {
		return nil
	}

	info, err := folder.Stat(relative)
	if err == nil {
		err = folder.WriteFile(relative, []byte(changed), info.Mode().Perm())
	}

	if err != nil {
		slog.Error("change copied script failed", "err", err)

		return fmt.Errorf("change copied script: %w", err)
	}

	return nil
}

// changeText replaces each copied folder with its copy. It also replaces a
// temporary path, unless that path exists.
func (space *workspace) changeText(text string) string {
	entries, err := os.ReadDir(systemTemporary[0])
	if err != nil {
		slog.Warn("read temporary folder failed", "err", err)
	}

	exists := func(path string) bool {
		return slices.ContainsFunc(
			entries,
			func(entry os.DirEntry) bool {
				return entry.Name() == filepath.Base(path) &&
					!slices.Contains(systemTemporary, filepath.Clean(path))
			},
		)
	}

	var changes []folderChange

	for _, item := range space.copies {
		changes = append(changes, folderChange{from: item.source, to: item.target, keep: nil})
		// macOS links /tmp and /var to folders in /private.
		if short, found := strings.CutPrefix(item.source, "/private"); found {
			changes = append(changes, folderChange{from: short, to: item.target, keep: nil})
		}
	}

	for _, folder := range systemTemporary {
		changes = append(changes, folderChange{from: folder, to: space.temporary, keep: exists})
	}

	return changeFolders(text, changes)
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

// copied returns the path in a copy for a path inside a copied folder. It
// returns any other path without a change.
func (space *workspace) copied(path string) string {
	location := resolved(path)

	for _, item := range space.copies {
		if inside(item.source, location) {
			return filepath.Join(item.target, strings.TrimPrefix(location, item.source))
		}
	}

	return path
}

// real returns the source path for a path inside a copy.
func (space *workspace) real(path string) string {
	for _, item := range space.copies {
		if inside(item.target, path) {
			return filepath.Join(item.source, strings.TrimPrefix(path, item.target))
		}
	}

	return path
}

// missing returns a delete for each source entry that is not in the copy
// anymore. A deleted folder has one action, without its contents.
func (space *workspace) missing() []Action {
	var actions []Action

	for _, item := range space.copies {
		for _, entry := range item.missing() {
			actions = append(
				actions,
				Action{Kind: ActionDelete, Target: filepath.Join(item.source, entry)},
			)
		}
	}

	return actions
}

// missing returns the deleted paths inside the source. A dot means the source
// itself.
func (item folderCopy) missing() []string {
	folder, err := os.OpenRoot(item.target)
	if errors.Is(err, fs.ErrNotExist) {
		return []string{"."}
	}

	if err != nil {
		slog.Warn("open trial copy failed", "err", err)

		return nil
	}

	defer func() { _ = folder.Close() }()

	var deleted []string

	for _, entry := range item.entries {
		parentDeleted := slices.ContainsFunc(
			deleted,
			func(parent string) bool { return strings.HasPrefix(entry, parent+"/") },
		)
		if parentDeleted {
			continue
		}

		if _, err := folder.Lstat(entry); errors.Is(err, fs.ErrNotExist) {
			deleted = append(deleted, entry)
		}
	}

	return deleted
}
