package accessnotice

import (
	"context"
	"errors"
	"os"
	"testing"
	"testing/synctest"

	"goodkind.io/agent-gate/internal/fileaccess"
)

func TestProbe(t *testing.T) {
	t.Parallel()

	for _, result := range []error{nil, os.ErrPermission, os.ErrNotExist} {
		denied, err := probe(t.Context(), "probe", func(string) error { return result })
		if denied != (result == os.ErrPermission) || (err != nil) != (result == os.ErrNotExist) {
			t.Fatalf("open returned %v, denied=%v, err=%v", result, denied, err)
		}
	}
}

func TestProbeTimeout(t *testing.T) {
	t.Parallel()
	synctest.Test(
		t,
		func(t *testing.T) {
			resume := make(chan struct{})
			defer close(resume)
			open := func(string) error {
				<-resume

				return os.ErrPermission
			}

			for range 2 {
				denied, err := probe(context.Background(), "timeout", open)
				if denied || !errors.Is(err, fileaccess.ErrBlocked) {
					t.Fatalf("timeout: denied=%v err=%v", denied, err)
				}
			}
		},
	)
}
