//go:build !windows

package backuprepo

import (
	"context"
	"time"
)

// DisksSupported: Hier gibt es die Prüfung der Festplatten nicht.
const DisksSupported = false

func readRawDisks(context.Context, []string, time.Time) (rawDisks, error) {
	return rawDisks{}, ErrDisksUnsupported
}
