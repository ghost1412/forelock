package testutil

import "runtime"

// PermsEnforced reports whether the operating system enforces Unix file mode
// bits. On Windows, os.Chmod and os.Stat only model the read-only attribute,
// so a file created with mode 0600 reports -rw-rw-rw-; access there is governed
// by the ACLs of the containing folder. Tests that assert file modes check
// PermsEnforced first.
var PermsEnforced = runtime.GOOS != "windows"
