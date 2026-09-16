// Package migrations embeds the SQL schema migrations.
//
// The SQL files stay in their conventional location so the golang-migrate CLI
// can be pointed at this directory directly, while the embedded copy lets the
// migration command ship as a single binary with no runtime file dependency.
package migrations

import "embed"

// FS holds every .sql migration in this directory.
//
//go:embed *.sql
var FS embed.FS
