/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

const fidoUsagePage = 0xF1D0

type Device struct {
	Path    string
	Product string
	Bus     int
	Addr    int
	open    func() (Link, error)
}

func NewDevice(path, product string, open func() (Link, error)) Device {
	return Device{Path: path, Product: product, open: open}
}

func (d Device) String() string {
	return fmt.Sprintf("%s (%s)", d.Name(), d.Path)
}

func (d Device) Name() string {
	if d.Product == "" {
		return "FIDO device"
	}
	return d.Product
}

var SysfsRoot = "/sys"

func Enumerate() ([]Device, error) {
	if devs, ok := mockDevices(); ok {
		return devs, nil
	}
	if path := os.Getenv("FIDO2_TOKEN"); path != "" {
		d := Device{Path: path}
		d.open = func() (Link, error) { return openHidraw(path) }
		if name := filepath.Base(path); filepath.Dir(path) == "/dev" && strings.HasPrefix(name, "hidraw") {
			d.Product, d.Bus, d.Addr = sysfsDetails(filepath.Join(SysfsRoot, "class/hidraw", name))
		}
		return []Device{d}, nil
	}
	return enumerateSysfs(SysfsRoot)
}

func enumerateSysfs(root string) ([]Device, error) {
	entries, err := os.ReadDir(filepath.Join(root, "class/hidraw"))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var devs []Device
	for _, e := range entries {
		dir := filepath.Join(root, "class/hidraw", e.Name())
		desc, err := os.ReadFile(filepath.Join(dir, "device/report_descriptor")) // #nosec G304 -- sysfs
		if err != nil || !IsFIDODescriptor(desc) {
			continue
		}
		path := "/dev/" + e.Name()
		d := Device{Path: path}
		d.Product, d.Bus, d.Addr = sysfsDetails(dir)
		d.open = func() (Link, error) { return openHidraw(path) }
		devs = append(devs, d)
	}
	sort.Slice(devs, func(i, j int) bool { return hidrawLess(devs[i].Path, devs[j].Path) })
	return devs, nil
}

func hidrawLess(a, b string) bool {
	na, ea := strconv.Atoi(strings.TrimPrefix(filepath.Base(a), "hidraw"))
	nb, eb := strconv.Atoi(strings.TrimPrefix(filepath.Base(b), "hidraw"))
	if ea == nil && eb == nil {
		return na < nb
	}
	return a < b
}

func sysfsDetails(dir string) (product string, bus, addr int) {
	if f, err := os.Open(filepath.Join(dir, "device/uevent")); err == nil { // #nosec G304 -- sysfs
		s := bufio.NewScanner(f)
		for s.Scan() {
			if v, ok := strings.CutPrefix(s.Text(), "HID_NAME="); ok {
				product = v
			}
		}
		_ = f.Close()
	}
	usb, err := filepath.EvalSymlinks(filepath.Join(dir, "device"))
	if err != nil {
		return product, 0, 0
	}
	for d := usb; d != "/" && d != "."; d = filepath.Dir(d) {
		b, errB := os.ReadFile(filepath.Join(d, "busnum")) // #nosec G304 -- sysfs
		a, errA := os.ReadFile(filepath.Join(d, "devnum")) // #nosec G304 -- sysfs
		if errB == nil && errA == nil {
			bus, _ = strconv.Atoi(strings.TrimSpace(string(b)))
			addr, _ = strconv.Atoi(strings.TrimSpace(string(a)))
			break
		}
	}
	return product, bus, addr
}

func IsFIDODescriptor(desc []byte) bool {
	for i := 0; i < len(desc); {
		prefix := desc[i]
		if prefix == 0xfe {
			if i+2 >= len(desc) {
				return false
			}
			i += 3 + int(desc[i+1])
			continue
		}
		size := int(prefix & 0x03)
		if size == 3 {
			size = 4
		}
		if i+1+size > len(desc) {
			return false
		}
		if prefix&0xfc == 0x04 {
			var v uint32
			for k := size - 1; k >= 0; k-- {
				v = v<<8 | uint32(desc[i+1+k])
			}
			if v == fidoUsagePage {
				return true
			}
		}
		i += 1 + size
	}
	return false
}

type hidraw struct{ fd int }

func openHidraw(path string) (Link, error) {
	fd, err := unix.Open(path, unix.O_RDWR|unix.O_CLOEXEC|unix.O_NONBLOCK|unix.O_NOCTTY, 0)
	if err != nil {
		return nil, fmt.Errorf("opening %s: %w", path, err)
	}
	return &hidraw{fd: fd}, nil
}

func (h *hidraw) FD() int { return h.fd }

func (h *hidraw) ReadReport(p []byte) (int, error) { return unix.Read(h.fd, p) }

func (h *hidraw) WriteReport(p []byte) error {
	buf := make([]byte, 1+len(p))
	copy(buf[1:], p)
	for {
		n, err := unix.Write(h.fd, buf)
		if errors.Is(err, unix.EAGAIN) {
			fds := []unix.PollFd{{Fd: int32(h.fd), Events: unix.POLLOUT}} // #nosec G115 -- a file descriptor
			if _, err := unix.Poll(fds, 1000); err != nil && !errors.Is(err, unix.EINTR) {
				return err
			}
			continue
		}
		if err != nil {
			return err
		}
		if n != len(buf) {
			return fmt.Errorf("short write to the device: %d of %d bytes", n, len(buf))
		}
		return nil
	}
}

func (h *hidraw) Close() error { return unix.Close(h.fd) }
