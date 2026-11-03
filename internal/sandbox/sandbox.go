/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package sandbox

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

func Harden() (ppid int, err error) {
	ppid = os.Getppid()
	if err := unix.Prctl(unix.PR_SET_DUMPABLE, 0, 0, 0, 0); err != nil {
		return ppid, fmt.Errorf("PR_SET_DUMPABLE: %w", err)
	}
	if err := unix.Setrlimit(unix.RLIMIT_CORE, &unix.Rlimit{}); err != nil {
		return ppid, fmt.Errorf("RLIMIT_CORE: %w", err)
	}
	if err := unix.Prctl(unix.PR_SET_PDEATHSIG, uintptr(unix.SIGUSR1), 0, 0, 0); err != nil {
		return ppid, fmt.Errorf("PR_SET_PDEATHSIG: %w", err)
	}
	return ppid, nil
}

func Dumpable() (bool, error) {
	v, err := unix.PrctlRetInt(unix.PR_GET_DUMPABLE, 0, 0, 0, 0)
	return v != 0, err
}

type rulesetAttr struct {
	handledFS  uint64
	handledNet uint64
}

const (
	fsWrites = unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM
	deviceRights = unix.LANDLOCK_ACCESS_FS_WRITE_FILE
)

type State struct {
	ABI     int
	Applied bool
	TSync   bool
	Net     bool
	Devices []string
	Reason  string
}

func (s State) String() string {
	if !s.Applied {
		return "unsandboxed: " + s.Reason
	}
	sync := "all threads via AllThreadsSyscall"
	if s.TSync {
		sync = "all threads via LANDLOCK_RESTRICT_SELF_TSYNC"
	}
	net := "network not restricted (ABI < 4)"
	if s.Net {
		net = "TCP bind and connect denied"
	}
	return fmt.Sprintf("Landlock ABI %d applied to %s; writable: %s; %s", s.ABI, sync, strings.Join(s.Devices, ", "), net)
}

func ABI() int {
	v, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, 0, 0, unix.LANDLOCK_CREATE_RULESET_VERSION)
	if errno != 0 {
		return 0
	}
	return int(v)
}

func Restrict() State {
	abi := ABI()
	if abi < 1 {
		return State{Reason: "the kernel has no Landlock"}
	}
	s := State{ABI: abi}
	handled := uint64(fsWrites)
	devRights := uint64(deviceRights)
	if abi >= 2 {
		handled |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		handled |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
		devRights |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}
	if abi >= 5 {
		handled |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
		devRights |= unix.LANDLOCK_ACCESS_FS_IOCTL_DEV
	}
	attr := rulesetAttr{handledFS: handled}
	size := unsafe.Sizeof(attr.handledFS)
	if abi >= 4 {
		attr.handledNet = unix.LANDLOCK_ACCESS_NET_BIND_TCP | unix.LANDLOCK_ACCESS_NET_CONNECT_TCP
		size = unsafe.Sizeof(attr)
		s.Net = true
	}
	fd, _, errno := unix.Syscall(unix.SYS_LANDLOCK_CREATE_RULESET, uintptr(unsafe.Pointer(&attr)), size, 0) // #nosec G103 -- the system call's ABI
	if errno != 0 {
		s.Reason = "landlock_create_ruleset: " + errno.Error()
		return s
	}
	defer func() { _ = unix.Close(int(fd)) }()
	paths, _ := filepath.Glob("/dev/hidraw*")
	paths = append(paths, "/dev/tty", "/dev/null")
	for _, p := range paths {
		if err := addPath(int(fd), p, devRights); err == nil {
			s.Devices = append(s.Devices, p)
		}
	}
	runtime.LockOSThread()
	defer runtime.UnlockOSThread()
	if err := noNewPrivs(); err != nil {
		s.Reason = "PR_SET_NO_NEW_PRIVS: " + err.Error()
		return s
	}
	_, _, errno = unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, unix.LANDLOCK_RESTRICT_SELF_TSYNC, 0)
	if errno == 0 {
		s.Applied, s.TSync = true, true
		return s
	}
	if errno != unix.EINVAL {
		s.Reason = "landlock_restrict_self: " + errno.Error()
		return s
	}
	if _, _, errno := syscall.AllThreadsSyscall(unix.SYS_LANDLOCK_RESTRICT_SELF, fd, 0, 0); errno != 0 {
		s.Reason = "landlock_restrict_self on all threads: " + errno.Error()
		return s
	}
	s.Applied = true
	return s
}

func noNewPrivs() error {
	_, _, errno := syscall.AllThreadsSyscall(unix.SYS_PRCTL, unix.PR_SET_NO_NEW_PRIVS, 1, 0)
	if errno == 0 {
		return nil
	}
	if errno != syscall.ENOTSUP {
		return errno
	}
	return unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0)
}

func addPath(ruleset int, path string, rights uint64) error {
	fd, err := unix.Open(path, unix.O_PATH|unix.O_CLOEXEC, 0)
	if err != nil {
		return err
	}
	defer func() { _ = unix.Close(fd) }()
	attr := unix.LandlockPathBeneathAttr{Allowed_access: rights, Parent_fd: int32(fd)}                                                                   // #nosec G115 -- a file descriptor
	_, _, errno := unix.Syscall6(unix.SYS_LANDLOCK_ADD_RULE, uintptr(ruleset), unix.LANDLOCK_RULE_PATH_BENEATH, uintptr(unsafe.Pointer(&attr)), 0, 0, 0) // #nosec G103 -- the system call's ABI
	if errno != 0 {
		return errno
	}
	return nil
}

func DetectWSL(root string, getenv func(string) string) bool {
	if getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	if _, err := os.Stat(filepath.Join(root, "proc/sys/fs/binfmt_misc/WSLInterop")); err == nil {
		return true
	}
	v, err := os.ReadFile(filepath.Join(root, "proc/version")) // #nosec G304 -- a fixed path under the given root
	return err == nil && strings.Contains(strings.ToLower(string(v)), "microsoft")
}

func MlockAll() error {
	var lim unix.Rlimit
	if err := unix.Getrlimit(unix.RLIMIT_MEMLOCK, &lim); err != nil {
		return err
	}
	if lim.Cur != unix.RLIM_INFINITY && lim.Cur < 1<<30 {
		return fmt.Errorf("RLIMIT_MEMLOCK is %d bytes, too low for a Go process", lim.Cur)
	}
	if err := unix.Mlockall(unix.MCL_CURRENT | unix.MCL_FUTURE); err != nil {
		return errors.Join(errors.New("mlockall failed"), err)
	}
	return nil
}
