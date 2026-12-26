package auditstorage_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"goodkind.io/agent-gate/internal/auditstorage"
)

func auditDatabaseTemplate(t *testing.T) []byte {
	t.Helper()
	path := filepath.Join(t.TempDir(), "template.db")
	database, err := auditstorage.OpenWriter(t.Context(), path)
	if err != nil {
		t.Fatal(err)
	}

	if err := database.Close(); err != nil {
		t.Fatal(err)
	}

	template, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}

	return template
}

func seedAuditBucket(
	t *testing.T,
	catalog *auditstorage.Catalog,
	policy auditstorage.RotationPolicy,
	now time.Time,
	template []byte,
) auditstorage.Bucket {
	t.Helper()
	bucket := auditstorage.BucketForTest(catalog, policy, now)
	if err := os.WriteFile(bucket.Path, template, 0o600); err != nil {
		t.Fatal(err)
	}

	return bucket
}
