package semantic

import (
	"context"
	"errors"
	"testing"

	"google.golang.org/grpc"

	api "goodkind.io/lm-semantic-search/gen/go/lmsemanticsearch/v1"
)

type indexProbe struct {
	api.SemanticSearchDaemonServiceClient
	path   string
	status *bool
}

func (probe *indexProbe) GetIndex(
	_ context.Context,
	request *api.GetIndexRequest,
	_ ...grpc.CallOption,
) (*api.GetIndexResponse, error) {
	probe.path = request.GetPath()

	return &api.GetIndexResponse{Searchable: probe.status}, nil
}

func TestIndexStatus(t *testing.T) {
	t.Parallel()

	const path = "/workspace/main.go"

	for _, ready := range []bool{true, false} {
		probe := &indexProbe{status: &ready}
		got, err := lookup(t.Context(), probe, path)
		if err != nil || got != ready || probe.path != path {
			t.Fatalf("lookup returned %t for %q with error %v", got, probe.path, err)
		}
	}

	if _, err := lookup(t.Context(), &indexProbe{}, path); !errors.Is(err, errSemanticStatus) {
		t.Fatalf("missing status returned %v", err)
	}
}
