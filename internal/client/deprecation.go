package client

import (
	"net/http"
	"slices"
	"sync"
	"time"
)

// deprecations remembers when the operations that this provider still calls stop working.
type deprecations struct {
	mu     sync.Mutex
	unread []time.Time
	seen   map[time.Time]bool
}

// note records the notice that a deprecated operation sends with every answer.
func (d *deprecations) note(header http.Header) {
	if header.Get("Deprecation") == "" {
		return
	}
	// A notice without a readable date still counts, with a zero time.
	sunset, _ := http.ParseTime(header.Get("Sunset"))
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.seen[sunset] {
		return
	}
	if d.seen == nil {
		d.seen = map[time.Time]bool{}
	}
	d.seen[sunset] = true
	d.unread = append(d.unread, sunset)
}

// NewSunsets returns the dates when operations that this client called stop working.
// It returns each date once, so that Terraform doesn't repeat a warning for every
// resource. The time is zero if Subimage gave no date.
func (c *Client) NewSunsets() []time.Time {
	notices := &c.sender.deprecations
	notices.mu.Lock()
	defer notices.mu.Unlock()
	sunsets := notices.unread
	notices.unread = nil
	slices.SortFunc(sunsets, time.Time.Compare)
	return sunsets
}
