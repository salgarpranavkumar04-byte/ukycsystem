package reconcile

import "time"

// SetSettle changes how old a log line must be before it is judged.
func SetSettle(r *Runner, d time.Duration) { r.settle = d }
