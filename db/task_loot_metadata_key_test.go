package db

import (
	"context"
	"testing"
)

// TestLootMetadataReadSurvivesMissingKey pins the reason the metadata read
// exists: a listing that only needs "a secret is stored here" must work even
// when the at-rest key is not available in this process.
func TestLootMetadataReadSurvivesMissingKey(t *testing.T) {
	d, taskID := campaignFixture(t)
	ctx := context.Background()
	store := d.Loot(taskID)
	if _, err := store.Upsert(ctx, TaskLootInput{Kind: "password", Host: "h", Value: "s3cret"}); err != nil {
		t.Fatal(err)
	}
	prev := activeSecretBox.Swap(nil)
	t.Cleanup(func() { activeSecretBox.Store(prev) })
	meta, err := store.ListOptions(ctx, TaskLootListOptions{})
	if err != nil {
		t.Fatalf("metadata read failed without a key: %v", err)
	}
	if len(meta) != 1 || !meta[0].ValueSet || meta[0].Value != "" {
		t.Fatalf("metadata = %+v", meta)
	}
	if _, err := store.ListOptions(ctx, TaskLootListOptions{WithValues: true}); err == nil {
		t.Fatal("decrypting read succeeded without a key")
	}
}
