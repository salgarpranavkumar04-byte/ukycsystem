package fsm

import (
	"fmt"
	"sort"
	"strings"
	"sync"
)

// Described is the non-generic view of a machine, so machines over different
// state types can be held in one registry.
type Described interface {
	Name() string
	Doc() string
	SortedStates() []string
}

// Binding ties a machine to the column that persists its state.
type Binding struct {
	Aggregate string
	Table     string
	Column    string
	States    []string
	Doc       string
	// Machine is the type-erased machine, so conformance tests and tooling can
	// walk every registered aggregate without knowing its state type.
	Machine Erased
}

// ConstraintName is the conventional name for the generated CHECK constraint.
func (b Binding) ConstraintName() string {
	return fmt.Sprintf("%s_%s_known", b.Table, b.Column)
}

// CheckExpr renders the state list as a SQL boolean expression.
//
// States are emitted in lexical order so the generated text is stable across
// builds and a diff means the state set actually changed.
func (b Binding) CheckExpr() string {
	quoted := make([]string, 0, len(b.States))
	for _, s := range b.States {
		// State names come from Go constants, never user input, but quoting is
		// still done properly so a stray apostrophe could not produce
		// surprising SQL.
		quoted = append(quoted, "'"+strings.ReplaceAll(s, "'", "''")+"'")
	}
	return fmt.Sprintf("%s IN (%s)", b.Column, strings.Join(quoted, ", "))
}

// ConstraintDDL renders the ALTER TABLE that installs the constraint. Migrations
// paste this in rather than importing it, so the SQL a migration runs is the SQL
// that is reviewed; the parity test is what keeps the two honest.
func (b Binding) ConstraintDDL() string {
	return fmt.Sprintf("ALTER TABLE %s ADD CONSTRAINT %s CHECK (%s);",
		b.Table, b.ConstraintName(), b.CheckExpr())
}

var (
	registryMu sync.RWMutex
	registry   = map[string]Binding{}
)

// Register records where a machine's state is persisted.
//
// Domain packages call this from init, which makes the set of bindings
// available to the schema parity test without that test needing to know about
// each aggregate individually. Registering the same aggregate twice is a
// programming error and panics at start-up.
func Register(table, column string, m Erased) {
	registryMu.Lock()
	defer registryMu.Unlock()

	if _, dup := registry[m.Name()]; dup {
		panic(fmt.Sprintf("fsm: aggregate %q registered twice", m.Name()))
	}
	registry[m.Name()] = Binding{
		Aggregate: m.Name(),
		Table:     table,
		Column:    column,
		States:    m.SortedStates(),
		Doc:       m.Doc(),
		Machine:   m,
	}
}

// Registry returns every binding, ordered by aggregate name.
func Registry() []Binding {
	registryMu.RLock()
	defer registryMu.RUnlock()

	out := make([]Binding, 0, len(registry))
	for _, b := range registry {
		out = append(out, b)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Aggregate < out[j].Aggregate })
	return out
}
