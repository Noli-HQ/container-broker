package containerbroker

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"testing"

	"golang.org/x/sys/windows"
)

// setDACL replaces path's DACL. protection is PROTECTED_ or UNPROTECTED_DACL_SECURITY_INFORMATION.
func setDACL(t *testing.T, path, sddl string, protection windows.SECURITY_INFORMATION) {
	t.Helper()
	descriptor, err := windows.SecurityDescriptorFromString(sddl)
	if err != nil {
		t.Fatal(err)
	}
	dacl, _, err := descriptor.DACL()
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION|protection, nil, nil, dacl, nil); err != nil {
		t.Fatal(err)
	}
}

func checkDir(t *testing.T, path string) error {
	t.Helper()
	dir, err := openPath(path, windows.READ_CONTROL|windows.FILE_READ_ATTRIBUTES, shareAll, windows.OPEN_EXISTING, windows.FILE_FLAG_BACKUP_SEMANTICS, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer dir.Close()
	return checkPrivate(dir, true)
}

// privateParent is a directory whose children inherit only trusted grants, like a user profile.
func privateParent(t *testing.T) (path, user string) {
	t.Helper()
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	path = t.TempDir()
	setDACL(t, path, "D:P(A;OICI;FA;;;"+user+")(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", windows.PROTECTED_DACL_SECURITY_INFORMATION)
	return path, user
}

func TestPrivateDirSecuresAnInheritingDirectoryInPlace(t *testing.T) {
	parent, _ := privateParent(t)
	dir := filepath.Join(parent, "noli")
	if err := os.Mkdir(dir, 0o777); err != nil {
		t.Fatal(err)
	}
	// Go may protect a directory it creates, so make this one inherit explicitly.
	setDACL(t, dir, "D:", windows.UNPROTECTED_DACL_SECURITY_INFORMATION)
	if err := checkDir(t, dir); !errors.Is(err, errNotProtected) {
		t.Fatalf("fixture: %v", err)
	}
	for range 2 { // idempotent
		if err := privateDir(dir); err != nil {
			t.Fatal(err)
		}
		if err := checkDir(t, dir); err != nil {
			t.Fatal(err)
		}
	}
}

func TestPrivateDirRefusesWhatOthersCanReach(t *testing.T) {
	parent, user := privateParent(t)
	for name, tc := range map[string]struct {
		sddl       string
		protection windows.SECURITY_INFORMATION
	}{
		"everyone may read":    {"D:(A;OICI;FA;;;" + user + ")(A;OICI;FR;;;WD)", windows.UNPROTECTED_DACL_SECURITY_INFORMATION},
		"children are exposed": {"D:P(A;OICI;FA;;;" + user + ")(A;OICIIO;FR;;;WD)", windows.PROTECTED_DACL_SECURITY_INFORMATION},
	} {
		dir := filepath.Join(parent, name)
		if err := os.Mkdir(dir, 0o777); err != nil {
			t.Fatal(err)
		}
		setDACL(t, dir, tc.sddl, tc.protection)
		if err := privateDir(dir); !errors.Is(err, errNotPrivate) {
			t.Errorf("%s: %v", name, err)
		}
		if err := checkDir(t, dir); !errors.Is(err, errNotPrivate) {
			t.Errorf("%s was changed: %v", name, err)
		}
	}
	// A junction needs no privilege to create, unlike a symbolic link.
	target, junction := filepath.Join(parent, "target"), filepath.Join(parent, "junction")
	if err := os.Mkdir(target, 0o777); err != nil {
		t.Fatal(err)
	}
	if out, err := exec.Command("cmd", "/c", "mklink", "/J", junction, target).CombinedOutput(); err != nil {
		t.Fatalf("mklink: %v: %s", err, out)
	}
	if err := privateDir(junction); !errors.Is(err, errNotPrivate) {
		t.Errorf("junction: %v", err)
	}
}

func TestControlAndRestrictedEndpointsShareANewDirectory(t *testing.T) {
	parent, _ := privateParent(t)
	dir := filepath.Join(parent, "noli")
	control, err := listenOwnerOnlySocket(filepath.Join(dir, "control.sock"))
	if err != nil {
		t.Fatal(err)
	}
	defer control.Close()
	if err := checkDir(t, dir); err != nil {
		t.Fatalf("the control endpoint's directory: %v", err)
	}
	path := filepath.Join(dir, "mesh.sock")
	restricted, err := listenRestrictedSocket(path)
	if err != nil {
		t.Fatal(err)
	}
	go func() {
		if conn, err := restricted.Accept(); err == nil {
			_ = conn.Close()
		}
	}()
	conn, err := dialVerified(context.Background(), path)
	if err != nil {
		t.Fatal(err)
	}
	_ = conn.Close()
	if second, err := listenRestrictedSocket(path); err == nil {
		_ = second.Close()
		t.Fatal("replaced a live endpoint")
	}
	_ = restricted.Close()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("closing left the key file: %v", err)
	}
}

func TestOwnershipFollowsTheToken(t *testing.T) {
	user, err := currentUserSID()
	if err != nil {
		t.Fatal(err)
	}
	defaultOwner, err := currentOwnerSID()
	if err != nil {
		t.Fatal(err)
	}
	for sid, want := range map[string]bool{
		user: true, defaultOwner: true, systemSID: false, "S-1-1-0": false,
		administratorsSID: defaultOwner == administratorsSID || user == administratorsSID,
	} {
		if got, err := ownedByCurrentUser(sid); err != nil || got != want {
			t.Errorf("%s: %v %v, want %v", sid, got, err, want)
		}
	}
}
