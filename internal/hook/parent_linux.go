package hook

import (
	"errors"
	"os"
	"strconv"
	"strings"
)

var errInvalidProcessStat = errors.New("invalid process stat")

func readProcess(pid int) (processTableEntry, error) {
	dir, err := os.Open("/proc/" + strconv.Itoa(pid))
	if err != nil {
		return processTableEntry{}, processLookupError{cause: err}
	}
	defer dir.Close()
	// Keep both reads on the same process even if Linux reuses its PID.
	base := "/proc/self/fd/" + strconv.FormatUint(uint64(dir.Fd()), 10)
	stat, err := os.ReadFile(base + "/stat")
	if err != nil {
		return processTableEntry{}, processLookupError{cause: err}
	}

	parent, err := statParent(string(stat))
	if err != nil {
		return processTableEntry{}, processLookupError{cause: err}
	}

	path, err := os.Readlink(base + "/exe")
	if err != nil {
		return processTableEntry{}, processLookupError{cause: err}
	}

	return processTableEntry{parentID: parent, executablePath: path}, nil
}

func statParent(stat string) (int, error) {
	// The process name may contain spaces or closing parentheses.
	end := strings.LastIndexByte(stat, ')')
	fields := strings.Fields(stat[end+1:])
	if end < 0 || len(fields) <= 1 {
		return 0, errInvalidProcessStat
	}

	parent, err := strconv.Atoi(fields[1])
	if err != nil {
		return 0, processLookupError{cause: err}
	}

	return parent, nil
}
