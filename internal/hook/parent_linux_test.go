package hook

import "testing"

func TestParentAfterEmbeddedParenthesis(t *testing.T) {
	t.Parallel()

	parent, err := statParent("100 (command ) name) S 42 100 100")
	if err != nil || parent != 42 {
		t.Fatalf("parent=%d error=%v", parent, err)
	}
}
