package client

import "iter"

const pageSize = 100

// Page is one page of a list, and how many items the whole list has.
type Page[T any] struct {
	Items []T
	Total int
}

// All reads a list to its end, one page at a time. It stops at the first error.
func All[T any](fetch func(limit, offset int) (Page[T], error)) iter.Seq2[T, error] {
	return func(yield func(T, error) bool) {
		for offset := 0; ; {
			page, err := fetch(pageSize, offset)
			if err != nil {
				var none T
				yield(none, err)
				return
			}
			for _, item := range page.Items {
				if !yield(item, nil) {
					return
				}
			}
			offset += len(page.Items)
			// The server can return fewer items than the limit, so a short page
			// doesn't mean that it's the last one.
			if len(page.Items) == 0 || offset >= page.Total {
				return
			}
		}
	}
}
