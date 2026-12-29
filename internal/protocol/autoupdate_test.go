package protocol

import (
	"strings"
	"testing"
	"time"
)

func TestAutoUpdateStatusValidate(t *testing.T) {
	now := time.Now()
	for _, s := range []AutoUpdateStatus{{CheckedAt: now, State: AutoUpdateOff}, {CheckedAt: now, State: AutoUpdateOff, ResetAt: now},
		{CheckedAt: now, State: AutoUpdateFailed, Detail: "Zugriff verweigert"}} {
		if err := s.Validate(); err != nil {
			t.Errorf("%+v: %v", s, err)
		}
	}
	for _, s := range []AutoUpdateStatus{{State: AutoUpdateOff}, {CheckedAt: now, State: "on"}, {CheckedAt: now, State: AutoUpdateOff, ResetAt: now.Add(time.Second)},
		{CheckedAt: now, State: AutoUpdateFailed, Detail: "a\x00b"}, {CheckedAt: now, State: AutoUpdateFailed, Detail: strings.Repeat("x", 301)}} {
		if s.Validate() == nil {
			t.Errorf("%+v angenommen", s)
		}
	}
}
