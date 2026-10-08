// Package migrations is an institution node's own schema, applied to each
// institution's own database.
package migrations

import "embed"

// FS holds the node's migrations.
//
//go:embed *.sql
var FS embed.FS
