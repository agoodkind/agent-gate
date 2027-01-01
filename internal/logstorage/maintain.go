package logstorage

import (
	"bytes"
	"errors"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

// Maintain keeps supervisor output and fail-open evidence within their size limits.
func Maintain(stateDir string) (result error) {
	directory, err := openDirectory(stateDir)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}

	if err != nil {
		return err
	}

	defer func() { result = errors.Join(result, closeFile(directory)) }()

	for _, entry := range []struct {
		name  string
		prune func(*os.File) error
	}{
		{SupervisorName, trimSupervisor},
		{FailOpenName, func(file *os.File) error { return pruneFailOpen(directory, file, 0) }},
	} {
		err := withLockedFile(directory, entry.name, unix.O_RDWR, entry.prune)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			result = errors.Join(result, wrapError("maintain "+entry.name, err))
		}
	}

	return result
}

func readTail(file *os.File, limit int64) ([]byte, error) {
	info, err := file.Stat()
	if err != nil {
		return nil, wrapError("stat log tail", err)
	}

	start := max(int64(0), info.Size()-limit)
	data := make([]byte, info.Size()-start)
	count, err := file.ReadAt(data, start)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, wrapError("read log tail", err)
	}

	data = data[:count]
	if start > 0 {
		if newline := bytes.IndexByte(data, '\n'); newline >= 0 && newline+1 < len(data) {
			data = data[newline+1:]
		}
	}

	return data, nil
}

// trimSupervisor removes the oldest lines when the file is over its limit.
func trimSupervisor(file *os.File) error {
	info, err := file.Stat()
	if err != nil {
		return wrapError("stat supervisor log", err)
	}

	if info.Size() <= SupervisorMaxBytes {
		return nil
	}

	data, err := readTail(file, supervisorKeepBytes)
	if err != nil {
		return err
	}

	if _, err := file.WriteAt(data, 0); err != nil {
		return wrapError("write retained supervisor output", err)
	}

	return wrapError("truncate supervisor output", file.Truncate(int64(len(data))))
}

func markFailOpenTruncated(directory *os.File) error {
	file, err := openFile(directory, FailOpenTruncatedName, unix.O_CREAT|unix.O_WRONLY)
	if err != nil {
		return err
	}

	return closeFile(file)
}

// pruneFailOpen removes the oldest records when the file cannot fit the
// incoming bytes. It keeps complete records and marks the log as incomplete.
func pruneFailOpen(directory *os.File, file *os.File, incoming int64) error {
	info, err := file.Stat()
	if err != nil {
		return wrapError("stat fail-open evidence", err)
	}

	if info.Size()+incoming <= FailOpenMaxBytes {
		return nil
	}

	if err := markFailOpenTruncated(directory); err != nil {
		return err
	}

	data, err := readTail(file, failOpenKeepBytes)
	if err != nil {
		return err
	}

	data = data[:bytes.LastIndexByte(data, '\n')+1]
	if _, err := file.WriteAt(data, 0); err != nil {
		return wrapError("write newest fail-open evidence", err)
	}

	return wrapError("truncate fail-open evidence", file.Truncate(int64(len(data))))
}

// AppendFailOpen writes one record under the same file lock that Maintain uses.
func AppendFailOpen(stateDir string, line []byte) (result error) {
	if err := os.MkdirAll(stateDir, 0o700); err != nil {
		return wrapError("create fail-open directory", err)
	}

	directory, err := openDirectory(stateDir)
	if err != nil {
		return err
	}

	defer func() { result = errors.Join(result, closeFile(directory)) }()

	return withLockedFile(
		directory,
		FailOpenName,
		unix.O_RDWR|unix.O_CREAT,
		func(file *os.File) error {
			if int64(len(line)) > failOpenRecordLimit {
				return markFailOpenTruncated(directory)
			}

			if err := pruneFailOpen(directory, file, int64(len(line))); err != nil {
				return err
			}

			info, err := file.Stat()
			if err != nil {
				return wrapError("stat fail-open evidence before append", err)
			}

			_, err = file.WriteAt(line, info.Size())

			return wrapError("append fail-open evidence", err)
		},
	)
}

// ReadFailOpen reads a bounded snapshot after pruning oversized evidence.
func ReadFailOpen(stateDir string) (data []byte, result error) {
	directory, err := openDirectory(stateDir)
	if err != nil {
		return nil, err
	}

	defer func() { result = errors.Join(result, closeFile(directory)) }()
	result = withLockedFile(
		directory,
		FailOpenName,
		unix.O_RDWR,
		func(file *os.File) error {
			if err := pruneFailOpen(directory, file, 0); err != nil {
				return err
			}

			var err error
			data, err = io.ReadAll(io.LimitReader(file, FailOpenMaxBytes))

			return wrapError("read retained fail-open evidence", err)
		},
	)

	return data, result
}
