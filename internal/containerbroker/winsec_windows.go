package containerbroker

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"unsafe"

	"golang.org/x/sys/windows"
)

// Windows access checks matching noli-mesh-core's internal/winsec, which decides whether Mesh will
// use this broker's endpoint. Every check reads through an open handle, so replacing the path after
// the open cannot redirect it.

var (
	errNotPrivate = errors.New("not a private object of this user")
	// errNotProtected: private today, but its parent could still grant others access later.
	errNotProtected = errors.New("directory inherits its parent's permissions")
)

const (
	systemSID         = "S-1-5-18"
	administratorsSID = "S-1-5-32-544"

	// Allow ACEs that cannot be attributed to a plain SID.
	accessAllowedObjectACE         = 5
	accessAllowedCallbackACE       = 9
	accessAllowedCallbackObjectACE = 11
)

var currentUserSID = sync.OnceValues(func() (string, error) {
	user, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return "", err
	}
	return user.User.Sid.String(), nil
})

// currentOwnerSID is who owns objects this process creates without naming an owner: the user, or
// BUILTIN\Administrators when elevated.
var currentOwnerSID = sync.OnceValues(func() (string, error) {
	token := windows.GetCurrentProcessToken()
	var length uint32
	_ = windows.GetTokenInformation(token, windows.TokenOwner, nil, 0, &length)
	if length == 0 {
		return "", errNotPrivate
	}
	// TOKEN_OWNER is a SID pointer followed by the SID; uint64 storage keeps the pointer aligned.
	buffer := make([]uint64, (length+7)/8)
	if err := windows.GetTokenInformation(token, windows.TokenOwner, (*byte)(unsafe.Pointer(&buffer[0])), uint32(len(buffer)*8), &length); err != nil {
		return "", err
	}
	return (*struct{ Owner *windows.SID })(unsafe.Pointer(&buffer[0])).Owner.String(), nil
})

// ownedByCurrentUser accepts this user and this process's default owner. An ordinary process's
// default owner is the user, so only an elevated one also trusts what Administrators own.
func ownedByCurrentUser(owner string) (bool, error) {
	user, err := currentUserSID()
	if err != nil || owner == user {
		return err == nil, err
	}
	defaultOwner, err := currentOwnerSID()
	return err == nil && owner == defaultOwner, err
}

// openPath opens path without following a link, and lets a pipe server found there identify this
// process but never impersonate it.
func openPath(path string, access, share, disposition, flags uint32, descriptor *windows.SECURITY_DESCRIPTOR) (*os.File, error) {
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return nil, err
	}
	var attributes *windows.SecurityAttributes
	if descriptor != nil {
		attributes = &windows.SecurityAttributes{
			Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
			SecurityDescriptor: descriptor,
		}
	}
	handle, err := windows.CreateFile(name, access, share, attributes, disposition,
		flags|windows.FILE_FLAG_OPEN_REPARSE_POINT|windows.SECURITY_SQOS_PRESENT|windows.SECURITY_IDENTIFICATION, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open", Path: path, Err: err}
	}
	return os.NewFile(uintptr(handle), path), nil
}

const shareAll = windows.FILE_SHARE_READ | windows.FILE_SHARE_WRITE | windows.FILE_SHARE_DELETE

func ownerOnlyDescriptor(inherit bool) (*windows.SECURITY_DESCRIPTOR, error) {
	sid, err := currentUserSID()
	if err != nil {
		return nil, err
	}
	flags := ""
	if inherit {
		flags = "OICI"
	}
	return windows.SecurityDescriptorFromString(fmt.Sprintf("O:%sD:P(A;%s;FA;;;%s)", sid, flags, sid))
}

// ownerOnlyPipe is the security descriptor of a pipe only this user may open. It names the owner
// explicitly, because an elevated token would otherwise own it as Administrators.
func ownerOnlyPipe() (string, error) {
	sid, err := currentUserSID()
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("O:%sD:P(A;;GA;;;%s)", sid, sid), nil
}

func handleOwner(handle windows.Handle, kind windows.SE_OBJECT_TYPE) (string, error) {
	descriptor, err := windows.GetSecurityInfo(handle, kind, windows.OWNER_SECURITY_INFORMATION)
	if err != nil {
		return "", err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return "", err
	}
	if owner == nil {
		return "", errNotPrivate
	}
	return owner.String(), nil
}

// checkPrivate requires file to be a real file or directory that this user owns and no other account
// can use. A directory must also protect what is created inside it; errNotProtected is the only thing
// wrong with one that merely inherits its permissions.
func checkPrivate(file *os.File, directory bool) error {
	handle := windows.Handle(file.Fd())
	var info windows.ByHandleFileInformation
	if err := windows.GetFileInformationByHandle(handle, &info); err != nil {
		return err
	}
	if info.FileAttributes&windows.FILE_ATTRIBUTE_REPARSE_POINT != 0 ||
		(info.FileAttributes&windows.FILE_ATTRIBUTE_DIRECTORY != 0) != directory {
		return errNotPrivate
	}
	user, err := currentUserSID()
	if err != nil {
		return err
	}
	owner, err := handleOwner(handle, windows.SE_FILE_OBJECT)
	if err != nil {
		return err
	}
	if owned, err := ownedByCurrentUser(owner); err != nil {
		return err
	} else if !owned {
		return errNotPrivate
	}
	descriptor, err := windows.GetSecurityInfo(handle, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil || dacl == nil { // No DACL means unrestricted access.
		return errNotPrivate
	}
	trusted := []string{user, systemSID, administratorsSID}
	for index := range dacl.AceCount {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(dacl, uint32(index), &ace); err != nil {
			return err
		}
		switch ace.Header.AceType {
		case windows.ACCESS_ALLOWED_ACE_TYPE:
			sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String()
			inheritOnly := ace.Header.AceFlags&windows.INHERIT_ONLY_ACE != 0
			if !slices.Contains(trusted, sid) && (directory || !inheritOnly) {
				return errNotPrivate
			}
		case accessAllowedObjectACE, accessAllowedCallbackACE, accessAllowedCallbackObjectACE:
			return errNotPrivate
		}
	}
	control, _, err := descriptor.Control()
	if err != nil {
		return err
	}
	if directory && control&windows.SE_DACL_PROTECTED == 0 {
		return errNotProtected
	}
	return nil
}

// createPrivateDir creates path as an owner-only directory unless something is already there.
func createPrivateDir(path string) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	descriptor, err := ownerOnlyDescriptor(true)
	if err != nil {
		return err
	}
	name, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return err
	}
	attributes := &windows.SecurityAttributes{
		Length:             uint32(unsafe.Sizeof(windows.SecurityAttributes{})),
		SecurityDescriptor: descriptor,
	}
	if err := windows.CreateDirectory(name, attributes); err != nil && !errors.Is(err, windows.ERROR_ALREADY_EXISTS) {
		return err
	}
	return nil
}

// privateDir creates path as an owner-only directory, or verifies the one that is there. One that
// only this user can already use, but that inherits its permissions, is made owner-only in place.
func privateDir(path string) error {
	if err := createPrivateDir(path); err != nil {
		return err
	}
	check := func(access uint32, secure bool) error {
		dir, err := openPath(path, access|windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, shareAll, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, nil)
		if err != nil {
			return err
		}
		defer dir.Close()
		err = checkPrivate(dir, true)
		if !secure || !errors.Is(err, errNotProtected) {
			return err
		}
		// This handle was just checked, so what is changed is what was found private.
		if err := protectDirectory(windows.Handle(dir.Fd())); err != nil {
			return err
		}
		return checkPrivate(dir, true)
	}
	if err := check(0, false); !errors.Is(err, errNotProtected) {
		return err
	}
	return check(windows.WRITE_DAC|windows.WRITE_OWNER, true)
}

func protectDirectory(handle windows.Handle) error {
	descriptor, err := ownerOnlyDescriptor(true)
	if err != nil {
		return err
	}
	owner, _, err := descriptor.Owner()
	if err != nil {
		return err
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		return err
	}
	return windows.SetSecurityInfo(handle, windows.SE_FILE_OBJECT,
		windows.OWNER_SECURITY_INFORMATION|windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		owner, nil, dacl, nil)
}

func readPipeKey(file *os.File) (string, error) {
	data, err := io.ReadAll(io.LimitReader(file, 64))
	if err != nil {
		return "", err
	}
	key := strings.TrimSpace(string(data))
	if !isLowerHex(key, pipeKeyLength) {
		return "", errors.New("endpoint has no valid pipe key")
	}
	return key, nil
}

func deleteByHandle(file *os.File) error {
	handle := windows.Handle(file.Fd())
	posix := uint32(windows.FILE_DISPOSITION_DELETE | windows.FILE_DISPOSITION_POSIX_SEMANTICS)
	err := windows.SetFileInformationByHandle(handle, windows.FileDispositionInfoEx, (*byte)(unsafe.Pointer(&posix)), uint32(unsafe.Sizeof(posix)))
	if errors.Is(err, windows.ERROR_INVALID_PARAMETER) || errors.Is(err, windows.ERROR_NOT_SUPPORTED) || errors.Is(err, windows.ERROR_INVALID_FUNCTION) {
		legacy := true
		err = windows.SetFileInformationByHandle(handle, windows.FileDispositionInfo, (*byte)(unsafe.Pointer(&legacy)), uint32(unsafe.Sizeof(legacy)))
	}
	return err
}

// removeKeyFile deletes path only while it still holds key, comparing and deleting through one
// handle, so a successor's endpoint survives.
func removeKeyFile(path, key string) {
	file, err := openPath(path, windows.GENERIC_READ|windows.DELETE, shareAll, windows.OPEN_EXISTING, 0, nil)
	if err != nil {
		return
	}
	defer file.Close()
	if found, err := readPipeKey(file); err == nil && found == key {
		_ = deleteByHandle(file)
	}
}

var waitNamedPipe = windows.NewLazySystemDLL("kernel32.dll").NewProc("WaitNamedPipeW")

// pipeExists reports whether anything listens on name, without connecting.
func pipeExists(name string) bool {
	wide, err := windows.UTF16PtrFromString(name)
	if err != nil {
		return false
	}
	ok, _, err := waitNamedPipe.Call(uintptr(unsafe.Pointer(wide)), 1)
	return ok != 0 || errors.Is(err, windows.ERROR_SEM_TIMEOUT)
}

// replaceStaleKeyFile removes this user's key file at path if nothing listens on the pipe it names.
func replaceStaleKeyFile(path string) error {
	file, err := openPath(path, windows.GENERIC_READ|windows.DELETE, shareAll, windows.OPEN_EXISTING, 0, nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("inspect restricted endpoint: %w", err)
	}
	defer file.Close()
	if err := checkPrivate(file, false); err != nil {
		return errors.New("restricted socket path is occupied by another file")
	}
	data, err := io.ReadAll(io.LimitReader(file, 64))
	if err != nil {
		return fmt.Errorf("inspect restricted endpoint: %w", err)
	}
	// An empty file is what a listener that died before publishing its key leaves behind.
	if key := strings.TrimSpace(string(data)); key != "" {
		if !isLowerHex(key, pipeKeyLength) {
			return errors.New("restricted socket path is occupied by another file")
		}
		if pipeExists(meshPipeName(path, key)) {
			return errors.New("restricted socket is already in use")
		}
	}
	return deleteByHandle(file)
}
