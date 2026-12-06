package log

import (
	"os"
	"path/filepath"
	"testing"
	"unsafe"

	"golang.org/x/sys/windows"
)

// rules reads back the access rules of path: the SIDs it allows, whether the
// rules are cut off from the parent, and how many were inherited.
func rules(t *testing.T, path string) (sids []string, protected bool, inherited int) {
	t.Helper()
	sd, err := windows.GetNamedSecurityInfo(path, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		t.Fatal(err)
	}
	control, _, err := sd.Control()
	if err != nil {
		t.Fatal(err)
	}
	acl, _, err := sd.DACL()
	if err != nil || acl == nil {
		t.Fatalf("DACL of %s: %v", path, err)
	}
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			t.Fatal(err)
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			t.Fatalf("%s: unexpected rule type %d", path, ace.Header.AceType)
		}
		if ace.Header.AceFlags&windows.INHERITED_ACE != 0 {
			inherited++
		}
		sids = append(sids, (*windows.SID)(unsafe.Pointer(&ace.SidStart)).String())
	}
	return sids, control&windows.SE_DACL_PROTECTED != 0, inherited
}

func TestInitRestrictsFolderToCurrentUser(t *testing.T) {
	me, err := currentUser()
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Join(t.TempDir(), "log")
	if _, _, err := InitDual(dir, ""); err != nil {
		t.Fatal(err)
	}
	// The folder: one rule, for this user, not taken from its parent.
	sids, protected, inherited := rules(t, dir)
	if len(sids) != 1 || sids[0] != me.String() || !protected || inherited != 0 {
		t.Errorf("folder rules: %v protected=%v inherited=%d, want only %s, protected, none inherited", sids, protected, inherited, me)
	}
	// Every file inside gets exactly that rule from the folder.
	for _, name := range []string{FileKey, FileSLHKey, FilePub, FileEntries} {
		sids, _, inherited := rules(t, filepath.Join(dir, name))
		if len(sids) != 1 || sids[0] != me.String() || inherited != 1 {
			t.Errorf("%s rules: %v inherited=%d, want only %s from the folder", name, sids, inherited, me)
		}
	}
	if owner, others, err := DirAccess(dir); err != nil || len(others) != 0 {
		t.Errorf("DirAccess of a restricted folder: %q %v %v", owner, others, err)
	}
	// The user still has full use of it.
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	l.Close()
}

func TestUpgradeRestrictsFolder(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "log")
	if _, err := Init(dir, ""); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o777); err != nil { // no-op on Windows, kept for symmetry
		t.Fatal(err)
	}
	// Open the folder to everyone, as a shared or copied folder would be.
	everyone, err := windows.CreateWellKnownSid(windows.WinWorldSid)
	if err != nil {
		t.Fatal(err)
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: fileAllAccess, AccessMode: windows.GRANT_ACCESS,
		Inheritance: windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{TrusteeForm: windows.TRUSTEE_IS_SID, TrusteeType: windows.TRUSTEE_IS_WELL_KNOWN_GROUP,
			TrusteeValue: windows.TrusteeValueFromSID(everyone)},
	}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION, nil, nil, acl, nil); err != nil {
		t.Fatal(err)
	}
	if _, others, err := DirAccess(dir); err != nil || len(others) != 1 {
		t.Fatalf("DirAccess of an open folder: %v %v, want Everyone", others, err)
	}
	if _, err := Upgrade(dir); err != nil {
		t.Fatal(err)
	}
	if owner, others, err := DirAccess(dir); err != nil || len(others) != 0 {
		t.Errorf("after Upgrade: %q %v %v, want a restricted folder", owner, others, err)
	}
}
