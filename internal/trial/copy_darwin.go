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

// workspace is the temporary folder of one trial.
type workspace struct {
	root      string
	copy      string
	home      string
	temporary string
	source    string
	entries   []string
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
		copy:      filepath.Join(root, "copy"),
		home:      filepath.Join(root, "home"),
		temporary: filepath.Join(root, "tmp"),
		source:    "",
		entries:   nil,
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

// load copies the source folder. It changes the paths of the source folder and
// of new temporary files in the copied scripts.
func (space *workspace) load(ctx context.Context, request Request) error {
	if err := checkSize(ctx, request); err != nil {
		return err
	}

	entries, err := os.ReadDir(request.Source)
	if err != nil {
		slog.ErrorContext(ctx, "read trial source failed", "err", err)

		return fmt.Errorf("read source folder: %w", err)
	}

	space.source = resolved(request.Source)

	for _, entry := range entries {
		space.entries = append(space.entries, entry.Name())
	}

	// A clone shares its data with the source until one of them changes. It needs
	// both folders on one volume.
	if unix.Clonefile(request.Source, space.copy, unix.CLONE_NOFOLLOW) != nil {
		if err := os.CopyFS(space.copy, os.DirFS(request.Source)); err != nil {
			slog.ErrorContext(ctx, "copy trial source failed", "err", err)

			return fmt.Errorf("copy source folder: %w", err)
		}
	}

	for _, script := range request.Scripts {
		if err := space.changeScript(script); err != nil {
			return err
		}
	}

	return nil
}

func checkSize(ctx context.Context, request Request) error {
	var size int64

	count := 0

	err := filepath.WalkDir(
		request.Source,
		func(_ string, entry fs.DirEntry, walkErr error) error {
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

			count++
			if count > request.MaxFiles || size > request.MaxBytes {
				return errFolderTooLarge
			}

			return ctx.Err()
		},
	)
	if err != nil {
		slog.WarnContext(ctx, "trial source not copied", "err", err)

		return fmt.Errorf("measure source folder: %w", err)
	}

	return nil
}

// changeScript changes the paths in one copied script. A script outside the
// source folder does not have a copy.
func (space *workspace) changeScript(script string) error {
	relative, err := filepath.Rel(space.source, resolved(script))
	if err != nil || !filepath.IsLocal(relative) {
		return nil
	}

	// A root does not follow a link that leaves the copy.
	folder, err := os.OpenRoot(space.copy)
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

// changeText replaces the source folder with the copy. It also replaces a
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

	changes := []folderChange{{from: space.source, to: space.copy, keep: nil}}
	// macOS links /tmp and /var to folders in /private.
	if short, found := strings.CutPrefix(space.source, "/private"); found {
		changes = append(changes, folderChange{from: short, to: space.copy, keep: nil})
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

// copied returns the path in the copy for a path inside the source folder. It
// returns any other path without a change.
func (space *workspace) copied(path string) string {
	relative, err := filepath.Rel(space.source, resolved(path))
	if err != nil || !filepath.IsLocal(relative) {
		return path
	}

	return filepath.Join(space.copy, relative)
}

// missing returns the real path of each source entry that the command deleted
// from the copy.
func (space *workspace) missing() []string {
	if _, err := os.Lstat(space.copy); errors.Is(err, fs.ErrNotExist) {
		return []string{space.source}
	}

	var paths []string

	for _, name := range space.entries {
		if _, err := os.Lstat(filepath.Join(space.copy, name)); errors.Is(err, fs.ErrNotExist) {
			paths = append(paths, filepath.Join(space.source, name))
		}
	}

	return paths
}
