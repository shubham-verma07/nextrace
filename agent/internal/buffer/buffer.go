// Package buffer is a bounded, persistent FIFO of telemetry batches on local disk, so samples
// survive server outages and agent restarts. When the size limit is reached the oldest batches are
// dropped and counted (reported in agent health), never silently.
package buffer

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"

	"nextrace/agent/internal/model"
)

// Queue stores one file per batch: <seq>.json, written atomically (tmp + rename).
type Queue struct {
	mu       sync.Mutex
	dir      string
	maxBytes int64
	seq      uint64
	Dropped  uint64
}

// Open creates the directory and resumes the sequence.
func Open(dir string, maxBytes int64) (*Queue, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	q := &Queue{dir: dir, maxBytes: maxBytes}
	for _, f := range q.files() {
		var s uint64
		fmt.Sscanf(strings.TrimSuffix(f, ".json"), "%d", &s)
		if s > q.seq {
			q.seq = s
		}
	}
	// remove partial writes from a crash
	tmps, _ := filepath.Glob(filepath.Join(dir, "*.tmp"))
	for _, t := range tmps {
		os.Remove(t)
	}
	return q, nil
}

// SetLimit changes the size limit (server configuration).
func (q *Queue) SetLimit(maxBytes int64) {
	q.mu.Lock()
	q.maxBytes = maxBytes
	q.mu.Unlock()
}

func (q *Queue) files() []string {
	ents, _ := os.ReadDir(q.dir)
	var out []string
	for _, e := range ents {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".json") {
			out = append(out, e.Name())
		}
	}
	sort.Slice(out, func(i, j int) bool {
		var a, b uint64
		fmt.Sscanf(out[i], "%d", &a)
		fmt.Sscanf(out[j], "%d", &b)
		return a < b
	})
	return out
}

// Push appends a batch, evicting the oldest batches if needed.
func (q *Queue) Push(b model.Batch) error {
	data, err := json.Marshal(b)
	if err != nil {
		return err
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.seq++
	name := fmt.Sprintf("%020d.json", q.seq)
	tmp := filepath.Join(q.dir, name+".tmp")
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, filepath.Join(q.dir, name)); err != nil {
		return err
	}
	q.enforce()
	return nil
}

func (q *Queue) enforce() {
	files := q.files()
	var total int64
	sizes := make([]int64, len(files))
	for i, f := range files {
		if st, err := os.Stat(filepath.Join(q.dir, f)); err == nil {
			sizes[i] = st.Size()
			total += st.Size()
		}
	}
	for i := 0; total > q.maxBytes && i < len(files)-1; i++ {
		if os.Remove(filepath.Join(q.dir, files[i])) == nil {
			total -= sizes[i]
			q.Dropped++
		}
	}
}

// Peek returns the oldest batch and its handle.
func (q *Queue) Peek() (model.Batch, string, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()
	for _, f := range q.files() {
		data, err := os.ReadFile(filepath.Join(q.dir, f))
		var b model.Batch
		if err == nil && json.Unmarshal(data, &b) == nil {
			return b, f, true
		}
		os.Remove(filepath.Join(q.dir, f)) // corrupt file: drop it
		q.Dropped++
	}
	return model.Batch{}, "", false
}

// Ack removes a batch after the server accepted it (or rejected it permanently).
func (q *Queue) Ack(handle string) {
	q.mu.Lock()
	os.Remove(filepath.Join(q.dir, filepath.Base(handle)))
	q.mu.Unlock()
}

// Len returns the number of buffered batches and their total size.
func (q *Queue) Len() (int, int64) {
	q.mu.Lock()
	defer q.mu.Unlock()
	var total int64
	files := q.files()
	for _, f := range files {
		if st, err := os.Stat(filepath.Join(q.dir, f)); err == nil {
			total += st.Size()
		}
	}
	return len(files), total
}
