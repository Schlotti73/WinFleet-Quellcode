package wu

import (
	"errors"

	"github.com/Schlotti73/WinFleet/internal/agent/runner"
)

func isIntegrity(err error) bool { return errors.Is(err, runner.ErrIntegrity) }
func isTimeout(err error) bool   { return errors.Is(err, runner.ErrTimeout) }
