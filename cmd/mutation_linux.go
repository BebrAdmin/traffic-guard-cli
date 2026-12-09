package main

import (
	"github.com/dotX12/traffic-guard/internal/logger"
	"github.com/dotX12/traffic-guard/internal/service"
	"golang.org/x/sys/unix"
	"os"
)

func withMutation(action func() error) error {
	if err := service.NewInstallerService(logger.Global().Logger).CheckRootPrivileges(); err != nil {
		return err
	}
	if err := os.MkdirAll("/run/lock", 0755); err != nil {
		return err
	}
	fd, err := unix.Open("/run/lock/traffic-guard.lock", unix.O_CREAT|unix.O_RDWR|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	file := os.NewFile(uintptr(fd), "traffic-guard.lock")
	defer file.Close()
	if err := unix.Flock(fd, unix.LOCK_EX); err != nil {
		return err
	}
	return action()
}
