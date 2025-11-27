package utils

import (
	"fmt"
)

type ErrorCode int

const (
	ErrSuccess ErrorCode = iota
	ErrInvalidArguments
	ErrHostResolution
	ErrPrivilege
	ErrScanRuntime
	ErrFileOutput
	ErrNetwork
	ErrTimeout
	ErrPermissionDenied
)

type ScanvoyError struct {
	Code    ErrorCode
	Message string
	Err     error
}

func (e *ScanvoyError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("%s: %v", e.Message, e.Err)
	}
	return e.Message
}

func (e *ScanvoyError) Unwrap() error {
	return e.Err
}

func (e *ScanvoyError) ExitCode() int {
	codeMap := map[ErrorCode]int{
		ErrSuccess:          0,
		ErrInvalidArguments: 1,
		ErrHostResolution:   2,
		ErrPrivilege:        3,
		ErrScanRuntime:      4,
		ErrFileOutput:       5,
		ErrNetwork:          6,
		ErrTimeout:          7,
		ErrPermissionDenied: 8,
	}
	if code, ok := codeMap[e.Code]; ok {
		return code
	}
	return 1
}

func NewError(code ErrorCode, message string, err error) *ScanvoyError {
	return &ScanvoyError{
		Code:    code,
		Message: message,
		Err:     err,
	}
}

func NewInvalidArgumentError(message string) *ScanvoyError {
	return &ScanvoyError{
		Code:    ErrInvalidArguments,
		Message: message,
	}
}

func NewHostResolutionError(host string, err error) *ScanvoyError {
	return &ScanvoyError{
		Code:    ErrHostResolution,
		Message: fmt.Sprintf("failed to resolve host: %s", host),
		Err:     err,
	}
}

func NewPrivilegeError(operation string) *ScanvoyError {
	return &ScanvoyError{
		Code:    ErrPrivilege,
		Message: fmt.Sprintf("insufficient privileges for %s (requires root or CAP_NET_RAW)", operation),
	}
}

func NewScanRuntimeError(message string, err error) *ScanvoyError {
	return &ScanvoyError{
		Code:    ErrScanRuntime,
		Message: message,
		Err:     err,
	}
}

func NewFileOutputError(filename string, err error) *ScanvoyError {
	return &ScanvoyError{
		Code:    ErrFileOutput,
		Message: fmt.Sprintf("failed to write output to %s", filename),
		Err:     err,
	}
}

func NewNetworkError(message string, err error) *ScanvoyError {
	return &ScanvoyError{
		Code:    ErrNetwork,
		Message: message,
		Err:     err,
	}
}

func NewTimeoutError(operation string) *ScanvoyError {
	return &ScanvoyError{
		Code:    ErrTimeout,
		Message: fmt.Sprintf("timeout during %s", operation),
	}
}
