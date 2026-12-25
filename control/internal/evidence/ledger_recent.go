package evidence

// Recent returns up to the newest limit records in chronological order. The
// in-memory ring is bounded; limit is clamped to [1, 500].
func (l *Ledger) Recent(limit int) []Record {
	l.mu.Lock()
	defer l.mu.Unlock()
	if limit < 1 {
		limit = 100
	}
	if limit > 500 {
		limit = 500
	}
	if limit > len(l.recent) {
		limit = len(l.recent)
	}
	out := append([]Record(nil), l.recent[len(l.recent)-limit:]...)
	for i, j := 0, len(out)-1; i < j; i, j = i+1, j-1 {
		out[i], out[j] = out[j], out[i]
	}
	return out
}
