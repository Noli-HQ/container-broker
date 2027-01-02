package containerbroker

import "testing"

func TestValidateWindowsControlPath(t *testing.T) {
	for _, path := range []string{`C:\noli\mesh.sock`, `c:/noli/mesh.sock`, `D:\a\..b\c..`} {
		if err := validateWindowsControlPath(path); err != nil {
			t.Errorf("%s: %v", path, err)
		}
	}
	for _, path := range []string{
		``, `C:`, `C:\`, `mesh.sock`, `\\server\share\x`, `//server/share/x`, `\/server/x`, `/\server/x`, `\\.\pipe\x`, `\\?\C:\x`,
		`C:mesh.sock`, `1:\x`, `C:\noli\`, `C:\noli/`, `C:\noli\..\x`, `C:/noli/../x`, `C:\..`,
	} {
		if validateWindowsControlPath(path) == nil {
			t.Errorf("accepted %q", path)
		}
	}
}

func TestPipeNameMatchesMesh(t *testing.T) {
	const want = `\\.\pipe\noli-ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad-0123456789abcdef0123456789abcdef`
	if got := meshPipeName("abc", "0123456789abcdef0123456789abcdef"); got != want {
		t.Fatalf("got %s", got)
	}
}
