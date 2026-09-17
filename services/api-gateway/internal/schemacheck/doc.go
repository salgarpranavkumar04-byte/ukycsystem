// Package schemacheck holds cross-cutting assertions about the database schema.
//
// It exists as its own package so the parity test can import every domain
// package at once without any of them depending on each other, and without the
// database layer depending on the domain.
//
// When a new aggregate gains a state machine, add a blank import for it in
// parity_test.go. That single line is what makes its constraint checked.
package schemacheck
