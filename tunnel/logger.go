package tunnel

import (
	"fmt"
	"sync/atomic"
)

// Logger receives the core's log lines: one call per line, from any goroutine. The app implements
// it (a gomobile callback interface) to route the lines to logcat. Lines never carry a key.
type Logger interface {
	Log(line string)
}

var current atomic.Pointer[Logger]

// SetLogger routes the core's log lines to l; nil turns logging off, which is the default.
func SetLogger(l Logger) {
	if l == nil {
		current.Store(nil)
		return
	}
	current.Store(&l)
}

func logf(format string, args ...any) {
	if l := current.Load(); l != nil {
		(*l).Log(fmt.Sprintf(format, args...))
	}
}
