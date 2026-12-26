package hook

import (
	"bytes"
	"errors"

	"golang.org/x/sys/unix"
)

var (
	errProcessExited          = errors.New("process exited")
	errProcessAncestryChanged = errors.New("process ancestry changed during lookup")
	errKernelProcessArguments = errors.New("kernel process arguments are incomplete")
	errKernelExecutablePath   = errors.New("kernel executable path is missing")
)

func readProcess(pid int) (processTableEntry, error) {
	info, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return processTableEntry{}, processLookupError{cause: err}
	}

	if int(info.Proc.P_pid) != pid {
		return processTableEntry{}, errProcessExited
	}

	path, err := executablePath(pid)
	if err != nil {
		return processTableEntry{}, processLookupError{cause: err}
	}

	check, err := unix.SysctlKinfoProc("kern.proc.pid", pid)
	if err != nil {
		return processTableEntry{}, processLookupError{cause: err}
	}

	if check.Proc.P_starttime != info.Proc.P_starttime || check.Eproc.Ppid != info.Eproc.Ppid {
		return processTableEntry{}, errProcessAncestryChanged
	}

	return processTableEntry{parentID: int(info.Eproc.Ppid), executablePath: path}, nil
}

func executablePath(pid int) (string, error) {
	args, err := unix.SysctlRaw("kern.procargs2", pid)
	if err != nil {
		return "", processLookupError{cause: err}
	}
	defer clear(args)
	const countSize = 4
	if len(args) <= countSize {
		return "", errKernelProcessArguments
	}

	path, _, found := bytes.Cut(args[countSize:], []byte{0})
	if !found || len(path) == 0 {
		return "", errKernelExecutablePath
	}

	return string(path), nil
}
