package buffer

import (
	"fmt"
	"strings"
	"testing"

	"nextrace/agent/internal/model"
)

func batch(i int, pad int) model.Batch {
	return model.Batch{BatchID: fmt.Sprintf("b-%08d", i), Samples: []model.Sample{{TS: strings.Repeat("x", pad), IntervalS: 5}}}
}

func TestFIFOPersistenceAndBound(t *testing.T) {
	dir := t.TempDir()
	q, _ := Open(dir, 10_000)
	for i := 1; i <= 3; i++ {
		if err := q.Push(batch(i, 10)); err != nil {
			t.Fatal(err)
		}
	}
	// reopen: survives restart, order preserved
	q2, _ := Open(dir, 10_000)
	b, h, ok := q2.Peek()
	if !ok || b.BatchID != "b-00000001" {
		t.Fatalf("got %v", b.BatchID)
	}
	q2.Ack(h)
	q2.Push(batch(4, 10))
	b, _, _ = q2.Peek()
	if b.BatchID != "b-00000002" {
		t.Fatalf("FIFO broken: %s", b.BatchID)
	}
	// bound: big batches evict the oldest and are counted
	for i := 10; i < 20; i++ {
		q2.Push(batch(i, 3000))
	}
	n, size := q2.Len()
	if size > 10_000 || q2.Dropped == 0 || n == 0 {
		t.Fatalf("bound not enforced: n=%d size=%d dropped=%d", n, size, q2.Dropped)
	}
	b, _, _ = q2.Peek()
	if b.BatchID == "b-00000002" {
		t.Fatal("oldest should have been evicted")
	}
}
