package gitbranch

import (
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"goodkind.io/agent-gate/internal/testutil"
)

type branchTransport struct {
	branchCalls atomic.Int32
	ruleCalls   atomic.Int32
}

func (transport *branchTransport) RoundTrip(req *http.Request) (*http.Response, error) {
	response := &http.Response{StatusCode: http.StatusOK, Header: make(http.Header), Request: req}
	payload := `{"default_branch":"release/main"}`
	switch req.URL.EscapedPath() {
	case "/repos/demo/repo":
		transport.branchCalls.Add(1)
	case "/repos/demo/repo/rules/branches/release%2Fmain":
		transport.ruleCalls.Add(1)
		payload = `[{"type":"pull_request"}]`
		if req.URL.Query().Get("page") == "1" {
			response.Header.Set(
				"Link",
				`<https://api.github.com/repos/demo/repo/rules/branches/release%2Fmain?page=2>; rel="next"`,
			)
			payload = `[]`
		}
	default:
		response.StatusCode = http.StatusNotFound
	}

	if req.Header.Get("Authorization") != "Bearer fixture" {
		response.StatusCode = http.StatusUnauthorized
	}

	response.Body = io.NopCloser(strings.NewReader(payload))

	return response, nil
}

func TestProtectionLookupSharesRepositoryFacts(t *testing.T) {
	root, linked := testutil.GitCheckouts(t)
	testutil.WriteGitFile(
		t,
		filepath.Join(root, ".git", "config"),
		"[remote \"origin\"]\nurl = git@github.com:demo/repo.git\n",
	)
	client := NewProtectionClient("fixture", 4, time.Minute, time.Minute)
	transport := &branchTransport{}
	client.httpClient.Transport = transport
	var group sync.WaitGroup

	for _, path := range []string{root, linked, root, linked} {
		group.Go(func() {
			protected, err := client.RequiresPullRequest(t.Context(), path, false, false, "")
			if err != nil || !protected {
				t.Errorf("check %s: protected=%t err=%v", path, protected, err)
			}
		})
	}

	group.Wait()
	if transport.branchCalls.Load() != 1 || transport.ruleCalls.Load() != 2 {
		t.Fatalf(
			"default branch calls=%d, rule pages=%d",
			transport.branchCalls.Load(),
			transport.ruleCalls.Load(),
		)
	}

	client.rules.values.Purge()
	protected, err := client.RequiresPullRequest(t.Context(), root, false, false, "")
	if err != nil || !protected || transport.branchCalls.Load() != 1 ||
		transport.ruleCalls.Load() != 4 {
		t.Fatalf(
			"refresh rules: protected=%t err=%v, branch calls=%d rule pages=%d",
			protected,
			err,
			transport.branchCalls.Load(),
			transport.ruleCalls.Load(),
		)
	}
}

func TestProtectionLookupLocalExemptions(t *testing.T) {
	root := testutil.NewGitRepository(t, "main").Primary
	testutil.WriteGitFile(
		t,
		filepath.Join(root, ".git", "config"),
		"[remote \"origin\"]\nurl = https://github.com/demo/repo.git\n[example]\npath = "+root+"\n",
	)
	testutil.WriteGitFile(t, filepath.Join(root, ".gitignore"), "*.out\n")
	client := NewProtectionClient("", 4, time.Minute, time.Minute)
	target := filepath.Join(root, "nested", "new.out")

	for _, test := range []struct {
		directoryOnly, respectIgnore bool
		key                          string
	}{
		{true, false, ""},
		{false, true, ""},
		{false, false, "example.path"},
	} {
		protected, err := client.RequiresPullRequest(
			t.Context(),
			target,
			test.directoryOnly,
			test.respectIgnore,
			test.key,
		)
		if err != nil || protected {
			t.Errorf("local exemption %+v: protected=%t err=%v", test, protected, err)
		}
	}

	if _, err := client.RequiresPullRequest(t.Context(), target, false, false, ""); err == nil {
		t.Fatal("expected credential failure for an unexempted path")
	}
}
