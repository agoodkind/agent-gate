package trial

import (
	"bytes"
	"fmt"
	"io"
	"log/slog"
	"os"
	"time"
)

const (
	// maximumOutput is the size of the output or upload that a trial checks.
	maximumOutput = 4 << 20
	// outputWait is the time to read the rest of the output after the command
	// ends.
	outputWait = 300 * time.Millisecond
)

// finish returns the kept output. The command and its processes already ended.
func (output *outputReader) finish() []byte {
	_ = output.write.Close()
	_ = output.read.SetReadDeadline(time.Now().Add(outputWait))

	return <-output.done
}

// stop ends the reader of a trial without a result. It has no effect after
// finish.
func (output *outputReader) stop() {
	_ = output.write.Close()
	_ = output.read.SetReadDeadline(time.Now())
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
