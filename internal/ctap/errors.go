/* SPDX-License-Identifier: MIT
 * Copyright (C) 2026 Jaxxen
 */

package ctap

import (
	"errors"
	"fmt"
)

type Status byte

const (
	StatusOK                 Status = 0x00
	StatusInvalidCommand     Status = 0x01
	StatusInvalidParameter   Status = 0x02
	StatusInvalidLength      Status = 0x03
	StatusChannelBusy        Status = 0x06
	StatusInvalidCBOR        Status = 0x12
	StatusMissingParameter   Status = 0x14
	StatusLimitExceeded      Status = 0x15
	StatusCredentialExcluded Status = 0x19
	StatusInvalidCredential  Status = 0x22
	StatusUnsupportedAlg     Status = 0x26
	StatusOperationDenied    Status = 0x27
	StatusKeyStoreFull       Status = 0x28
	StatusUnsupportedOption  Status = 0x2B
	StatusInvalidOption      Status = 0x2C
	StatusKeepaliveCancel    Status = 0x2D
	StatusNoCredentials      Status = 0x2E
	StatusUserActionTimeout  Status = 0x2F
	StatusNotAllowed         Status = 0x30
	StatusPINInvalid         Status = 0x31
	StatusPINBlocked         Status = 0x32
	StatusPINAuthInvalid     Status = 0x33
	StatusPINAuthBlocked     Status = 0x34
	StatusPINNotSet          Status = 0x35
	StatusPUATRequired       Status = 0x36
	StatusPINPolicyViolation Status = 0x37
	StatusRequestTooLarge    Status = 0x39
	StatusActionTimeout      Status = 0x3A
	StatusUPRequired         Status = 0x3B
	StatusUVBlocked          Status = 0x3C
	StatusUVInvalid          Status = 0x3F
	StatusUnauthorizedPerm   Status = 0x40
)

var statusNames = map[Status]string{ // #nosec G101 -- CTAP status names, not credentials
	StatusInvalidCommand:     "CTAP1_ERR_INVALID_COMMAND",
	StatusInvalidParameter:   "CTAP1_ERR_INVALID_PARAMETER",
	StatusInvalidLength:      "CTAP1_ERR_INVALID_LENGTH",
	StatusChannelBusy:        "CTAP1_ERR_CHANNEL_BUSY",
	StatusInvalidCBOR:        "CTAP2_ERR_INVALID_CBOR",
	StatusMissingParameter:   "CTAP2_ERR_MISSING_PARAMETER",
	StatusLimitExceeded:      "CTAP2_ERR_LIMIT_EXCEEDED",
	StatusCredentialExcluded: "CTAP2_ERR_CREDENTIAL_EXCLUDED",
	StatusInvalidCredential:  "CTAP2_ERR_INVALID_CREDENTIAL",
	StatusUnsupportedAlg:     "CTAP2_ERR_UNSUPPORTED_ALGORITHM",
	StatusOperationDenied:    "CTAP2_ERR_OPERATION_DENIED",
	StatusKeyStoreFull:       "CTAP2_ERR_KEY_STORE_FULL",
	StatusUnsupportedOption:  "CTAP2_ERR_UNSUPPORTED_OPTION",
	StatusInvalidOption:      "CTAP2_ERR_INVALID_OPTION",
	StatusKeepaliveCancel:    "CTAP2_ERR_KEEPALIVE_CANCEL",
	StatusNoCredentials:      "CTAP2_ERR_NO_CREDENTIALS",
	StatusUserActionTimeout:  "CTAP2_ERR_USER_ACTION_TIMEOUT",
	StatusNotAllowed:         "CTAP2_ERR_NOT_ALLOWED",
	StatusPINInvalid:         "CTAP2_ERR_PIN_INVALID",
	StatusPINBlocked:         "CTAP2_ERR_PIN_BLOCKED",
	StatusPINAuthInvalid:     "CTAP2_ERR_PIN_AUTH_INVALID",
	StatusPINAuthBlocked:     "CTAP2_ERR_PIN_AUTH_BLOCKED",
	StatusPINNotSet:          "CTAP2_ERR_PIN_NOT_SET",
	StatusPUATRequired:       "CTAP2_ERR_PUAT_REQUIRED",
	StatusPINPolicyViolation: "CTAP2_ERR_PIN_POLICY_VIOLATION",
	StatusRequestTooLarge:    "CTAP2_ERR_REQUEST_TOO_LARGE",
	StatusActionTimeout:      "CTAP2_ERR_ACTION_TIMEOUT",
	StatusUPRequired:         "CTAP2_ERR_UP_REQUIRED",
	StatusUVBlocked:          "CTAP2_ERR_UV_BLOCKED",
	StatusUVInvalid:          "CTAP2_ERR_UV_INVALID",
	StatusUnauthorizedPerm:   "CTAP2_ERR_UNAUTHORIZED_PERMISSION",
}

func (s Status) String() string {
	if n, ok := statusNames[s]; ok {
		return n
	}
	return fmt.Sprintf("CTAP status %#02x", byte(s))
}

type StatusError struct {
	Status Status
}

func (e *StatusError) Error() string { return e.Status.String() }

func IsStatus(err error, s Status) bool {
	var se *StatusError
	return errors.As(err, &se) && se.Status == s
}

type HIDError struct {
	Code byte
}

func (e *HIDError) Error() string {
	if e.Code == hidErrChannelBusy {
		return "CTAPHID channel busy"
	}
	return fmt.Sprintf("CTAPHID error %#02x", e.Code)
}

var (
	ErrCanceled    = errors.New("canceled")
	ErrTimeout     = errors.New("timed out waiting for the key")
	ErrBusy        = errors.New("key is still busy with an interrupted request")
	ErrChannelBusy = errors.New("CTAPHID channel busy")
	ErrMalformed   = errors.New("malformed response from the authenticator")
)

func malformed(format string, args ...any) error {
	return fmt.Errorf("%w: %s", ErrMalformed, fmt.Sprintf(format, args...))
}
