// Package designcheck makes the design documents load-bearing.
//
// Several Phase 1 documents contain tables that claim something about the code:
// the failure matrix in `13-end-to-end-flows.md` §39 says every failure mode has
// a test, and names it. A table like that rots the moment a test is renamed or
// deleted, and nothing notices — the document keeps claiming coverage that is no
// longer there.
//
// The tests here read those tables out of the markdown and resolve their claims
// against the source. A renamed test, a deleted test or a new failure row
// without one breaks the build, which is the only way a document's claim stays
// true over a year of changes.
//
// They are read-only: they parse files and assert, and never write.
package designcheck
