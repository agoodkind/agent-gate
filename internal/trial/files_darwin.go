package trial

/*
#include <libproc.h>
#include <sys/proc_info.h>
*/
import "C"

import (
	"strings"
	"unsafe"
)

// maximumOpenFiles is the number of open files that the search reads.
const maximumOpenFiles = 4096

// usesFolder reports whether a process has its working folder or an open file
// inside a folder. It asks the kernel, because lsof uses much more CPU time.
func usesFolder(process int, folder string) bool {
	inside := func(path *C.char) bool {
		text := C.GoString(path)

		return text == folder || strings.HasPrefix(text, folder+"/")
	}

	var folders C.struct_proc_vnodepathinfo

	// #nosec G103 -- the size limits what the kernel writes.
	size := C.proc_pidinfo(
		C.int(process),
		C.PROC_PIDVNODEPATHINFO,
		0,
		unsafe.Pointer(&folders),
		C.int(unsafe.Sizeof(folders)),
	)
	if uintptr(size) == unsafe.Sizeof(folders) && inside(&folders.pvi_cdir.vip_path[0]) {
		return true
	}

	files := make([]C.struct_proc_fdinfo, maximumOpenFiles)

	// #nosec G103 -- the size limits what the kernel writes.
	size = C.proc_pidinfo(
		C.int(process),
		C.PROC_PIDLISTFDS,
		0,
		unsafe.Pointer(&files[0]),
		C.int(maximumOpenFiles*unsafe.Sizeof(files[0])),
	)
	if size <= 0 {
		return false
	}

	for _, file := range files[:uintptr(size)/unsafe.Sizeof(files[0])] {
		if file.proc_fdtype != C.PROX_FDTYPE_VNODE {
			continue
		}

		var opened C.struct_vnode_fdinfowithpath

		// #nosec G103 -- the size limits what the kernel writes.
		size := C.proc_pidfdinfo(
			C.int(process),
			file.proc_fd,
			C.PROC_PIDFDVNODEPATHINFO,
			unsafe.Pointer(&opened),
			C.int(unsafe.Sizeof(opened)),
		)
		if uintptr(size) == unsafe.Sizeof(opened) && inside(&opened.pvip.vip_path[0]) {
			return true
		}
	}

	return false
}
