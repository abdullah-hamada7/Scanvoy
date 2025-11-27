package utils

import (
	"fmt"
	"os"
	"syscall"
)

func HasRawSocketPrivilege() bool {
	return os.Geteuid() == 0
}

func RequireRawSocketPrivilege(operation string) error {
	if !HasRawSocketPrivilege() {
		return NewPrivilegeError(operation)
	}
	return nil
}

func CheckPrivileges() {
	logger := GetLogger()

	if HasRawSocketPrivilege() {
		logger.Debug("Running with root privileges (UID: %d)", os.Geteuid())
	} else {
		logger.Warn("Running without root privileges - some scan types will be unavailable")
		logger.Warn("SYN scan, OS detection, and other raw socket operations require root")
	}
}

func GetEffectiveUID() int {
	return os.Geteuid()
}

func GetRealUID() int {
	return os.Getuid()
}

func DropPrivileges() error {
	realUID := os.Getuid()
	if realUID == 0 {
		return fmt.Errorf("cannot drop privileges: real UID is root")
	}

	if os.Geteuid() == 0 {
		if err := syscall.Setuid(realUID); err != nil {
			return fmt.Errorf("failed to drop privileges: %w", err)
		}
		GetLogger().Debug("Dropped privileges to UID %d", realUID)
	}

	return nil
}

func HasCapNetRaw() bool {
	return HasRawSocketPrivilege()
}
