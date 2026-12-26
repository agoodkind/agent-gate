package auditstorage

import "time"

// BucketForTest calculates a fixture bucket without publishing catalog state.
func BucketForTest(catalog *Catalog, policy RotationPolicy, now time.Time) Bucket {
	return catalog.current(policy, now)
}
