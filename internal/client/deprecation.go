package client

import (
	"context"
	"net/http"
	"slices"
	"sync"
	"time"
)

type sunsetsKey struct{}

// Sunsets collects when the deprecated operations that were called stop working.
type Sunsets struct {
	mu    sync.Mutex
	dates []time.Time
}

// CollectSunsets returns a context for calls to the API, and what collects the notices
// of deprecated operations among them.
func CollectSunsets(ctx context.Context) (context.Context, *Sunsets) {
	sunsets := &Sunsets{}
	return context.WithValue(ctx, sunsetsKey{}, sunsets), sunsets
}

// Dates returns each date once, the earliest first. The time is zero if Subimage gave
// no date.
func (s *Sunsets) Dates() []time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	dates := slices.SortedFunc(slices.Values(s.dates), time.Time.Compare)
	return slices.CompactFunc(dates, time.Time.Equal)
}

// noteDeprecation records the notice that a deprecated operation sends with every answer.
func noteDeprecation(ctx context.Context, header http.Header) {
	sunsets, collecting := ctx.Value(sunsetsKey{}).(*Sunsets)
	if !collecting || header.Get("Deprecation") == "" {
		return
	}
	// A notice without a readable date still counts, with a zero time.
	date, _ := http.ParseTime(header.Get("Sunset"))
	sunsets.mu.Lock()
	defer sunsets.mu.Unlock()
	sunsets.dates = append(sunsets.dates, date)
}
