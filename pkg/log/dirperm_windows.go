package log

import (
	"unsafe"

	"golang.org/x/sys/windows"
)

// fileAllAccess is FILE_ALL_ACCESS. A specific mask, not GENERIC_ALL: Windows
// splits a generic rule on a folder into two.
const fileAllAccess = 0x1F01FF

// currentUser returns the SID of the user running this process.
func currentUser() (*windows.SID, error) {
	tu, err := windows.GetCurrentProcessToken().GetTokenUser()
	if err != nil {
		return nil, err
	}
	return tu.User.Sid, nil
}

// restrictDir replaces the access rules of dir with a single rule, full
// control for the current user, inherited by everything inside, and cuts the
// folder off from the rules of its parent. Windows ignores the mode bits that
// protect key files elsewhere, so this is what keeps another local account
// from reading them.
func restrictDir(dir string) error {
	sid, err := currentUser()
	if err != nil {
		return err
	}
	acl, err := windows.ACLFromEntries([]windows.EXPLICIT_ACCESS{{
		AccessPermissions: fileAllAccess,
		AccessMode:        windows.GRANT_ACCESS,
		Inheritance:       windows.SUB_CONTAINERS_AND_OBJECTS_INHERIT,
		Trustee: windows.TRUSTEE{
			TrusteeForm:  windows.TRUSTEE_IS_SID,
			TrusteeType:  windows.TRUSTEE_IS_USER,
			TrusteeValue: windows.TrusteeValueFromSID(sid),
		},
	}}, nil)
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, acl, nil)
}

// DirAccess returns the current user's name and the other accounts the folder
// lets in. SYSTEM and the Administrators group are not listed: they can always
// take over a file, so they say nothing about whether the folder is shared.
// Deny rules are ignored. An error means the rules could not be read.
func DirAccess(dir string) (owner string, others []string, err error) {
	me, err := currentUser()
	if err != nil {
		return "", nil, err
	}
	owner = me.String()
	if name, domain, _, err := me.LookupAccount(""); err == nil {
		owner = domain + `\` + name
	}
	sd, err := windows.GetNamedSecurityInfo(dir, windows.SE_FILE_OBJECT, windows.DACL_SECURITY_INFORMATION)
	if err != nil {
		return owner, nil, err
	}
	acl, _, err := sd.DACL()
	if err != nil {
		return owner, nil, err
	}
	if acl == nil {
		return owner, []string{"Everyone (no access rules at all)"}, nil
	}
	ignore := map[string]bool{}
	for _, k := range []windows.WELL_KNOWN_SID_TYPE{windows.WinLocalSystemSid, windows.WinBuiltinAdministratorsSid} {
		if s, err := windows.CreateWellKnownSid(k); err == nil {
			ignore[s.String()] = true
		}
	}
	ignore[me.String()] = true
	for i := uint32(0); i < uint32(acl.AceCount); i++ {
		var ace *windows.ACCESS_ALLOWED_ACE
		if err := windows.GetAce(acl, i, &ace); err != nil {
			return owner, nil, err
		}
		if ace.Header.AceType != windows.ACCESS_ALLOWED_ACE_TYPE {
			continue
		}
		sid := (*windows.SID)(unsafe.Pointer(&ace.SidStart))
		if ignore[sid.String()] {
			continue
		}
		name := sid.String()
		if n, d, _, err := sid.LookupAccount(""); err == nil {
			name = n
			if d != "" {
				name = d + `\` + n
			}
		}
		others = append(others, name)
	}
	return owner, others, nil
}
