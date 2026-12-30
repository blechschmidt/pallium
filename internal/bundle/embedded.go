//go:build pallium_bundle

package bundle

import _ "embed"

// archive is the result of [Write].
//
//go:embed programs.zip
var archive string
