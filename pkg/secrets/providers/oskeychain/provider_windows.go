// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Jordan Ritz

//go:build windows

package oskeychain

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows Credential Manager constants.
const (
	credTypeGeneric = 1 // CRED_TYPE_GENERIC

	// credPersistSession scopes a credential to the current logon session: it
	// lives in memory for the session, is never persisted to disk and is gone at
	// logoff. It is the level of a store that is not native-only, which holds the
	// short-lived session token; the Linux session-keyring fallback has the same
	// lifetime.
	credPersistSession = 1 // CRED_PERSIST_SESSION

	// credPersistLocalMachine keeps a credential for every later logon session of
	// the same user on this machine. It is not visible to other users and does
	// not roam to other machines. It is the level of a native-only store
	// (ConfigNativeOnly), which holds long-lived secrets.
	credPersistLocalMachine = 2 // CRED_PERSIST_LOCAL_MACHINE

	// errorNotFound is returned by CredReadW/CredDeleteW when the target is absent.
	errorNotFound = 1168 // ERROR_NOT_FOUND
)

var (
	modadvapi32      = windows.NewLazySystemDLL("advapi32.dll")
	procCredWriteW   = modadvapi32.NewProc("CredWriteW")
	procCredReadW    = modadvapi32.NewProc("CredReadW")
	procCredDeleteW  = modadvapi32.NewProc("CredDeleteW")
	procCredFreeProc = modadvapi32.NewProc("CredFree")
)

// credentialW mirrors the Windows CREDENTIALW structure. Field order and
// padding must match the C ABI exactly (see wincred.h).
type credentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWritten        windows.Filetime
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

// credManBackend implements backend using the Windows Credential Manager.
type credManBackend struct {
	// persist is the CRED_PERSIST_* level set writes every item with:
	// credPersistSession or credPersistLocalMachine. set refuses any other
	// value, the zero value included, so a backend built as a bare literal
	// cannot write at a level nobody chose.
	persist uint32
}

// platformNewBackend returns the Credential Manager backend. It is always
// available on Windows. Its items are scoped to the logon session;
// CreateSecretStore takes the persistent variant for a native-only store.
func platformNewBackend() (backend, error) {
	return &credManBackend{persist: credPersistSession}, nil
}

// persistent implements persistentBackend: the returned backend writes items
// that outlive the logon session. Reads and deletes are the same for both
// variants, since the Credential Manager looks an item up by name whatever its
// persistence level.
func (b *credManBackend) persistent() backend {
	return &credManBackend{persist: credPersistLocalMachine}
}

func (b *credManBackend) name() string { return "windows-credential-manager" }

func (b *credManBackend) available() bool { return true }

func (b *credManBackend) set(key string, value []byte) error {
	if b.persist != credPersistSession && b.persist != credPersistLocalMachine {
		return fmt.Errorf("credential persistence level %d is not supported", b.persist)
	}
	target, err := windows.UTF16PtrFromString(key)
	if err != nil {
		return fmt.Errorf("invalid key: %w", err)
	}

	cred := credentialW{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(len(value)),
		Persist:            b.persist,
	}
	if len(value) > 0 {
		cred.CredentialBlob = &value[0]
	}

	ret, _, callErr := procCredWriteW.Call(
		uintptr(unsafe.Pointer(&cred)),
		0, // flags
	)
	if ret == 0 {
		return fmt.Errorf("CredWriteW failed: %w", callErr)
	}
	return nil
}

func (b *credManBackend) get(key string) ([]byte, error) {
	target, err := windows.UTF16PtrFromString(key)
	if err != nil {
		return nil, fmt.Errorf("invalid key: %w", err)
	}

	var pcred *credentialW
	ret, _, callErr := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)),
		uintptr(credTypeGeneric),
		0, // flags
		uintptr(unsafe.Pointer(&pcred)),
	)
	if ret == 0 {
		if errno, ok := callErr.(windows.Errno); ok && uintptr(errno) == errorNotFound {
			return nil, errSecretNotFound
		}
		return nil, fmt.Errorf("CredReadW failed: %w", callErr)
	}
	defer func() { _, _, _ = procCredFreeProc.Call(uintptr(unsafe.Pointer(pcred))) }()

	// Copy the blob out of the Credential Manager-allocated buffer before freeing.
	if pcred.CredentialBlobSize == 0 || pcred.CredentialBlob == nil {
		return []byte{}, nil
	}
	out := make([]byte, pcred.CredentialBlobSize)
	copy(out, unsafe.Slice(pcred.CredentialBlob, pcred.CredentialBlobSize))
	return out, nil
}

func (b *credManBackend) del(key string) error {
	target, err := windows.UTF16PtrFromString(key)
	if err != nil {
		return fmt.Errorf("invalid key: %w", err)
	}

	ret, _, callErr := procCredDeleteW.Call(
		uintptr(unsafe.Pointer(target)),
		uintptr(credTypeGeneric),
		0, // flags
	)
	if ret == 0 {
		if errno, ok := callErr.(windows.Errno); ok && uintptr(errno) == errorNotFound {
			// Deleting an absent key is not an error.
			return nil
		}
		return fmt.Errorf("CredDeleteW failed: %w", callErr)
	}
	return nil
}
