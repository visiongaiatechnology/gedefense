//go:build !linux

package integrity

import (
	"context"
	"errors"
)

func WatchIntegrityChanges(context.Context, []string) (<-chan struct{}, func(), error) {
	return nil, func() {}, errors.New("native integrity event watcher is unavailable on this platform")
}
