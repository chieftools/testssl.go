package probe

import (
	"errors"
	"syscall"
)

// isReset reports a connection reset, which servers use to reject a hello as well.
func isReset(err error) bool {
	return errors.Is(err, syscall.ECONNRESET) || errors.Is(err, syscall.EPIPE)
}
