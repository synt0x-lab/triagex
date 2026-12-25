// Package pagination implements opaque cursors for keyset pagination.
//
// A cursor encodes the sort key of the last row of a page. The next page starts
// strictly after it, which is stable under concurrent inserts and needs no OFFSET,
// whose cost grows with the page number: lists must stay fast in installations with
// 5 million findings.
//
// Cursors are not signed: a client can only craft one that skips rows it is
// allowed to see anyway, because authorization filters apply to every page.
package pagination

import (
	"encoding/base64"
	"encoding/json"
	"errors"
)

// Limits of a page size.
const (
	DefaultLimit = 50
	MaxLimit     = 200
)

// maxCursorLength bounds the size of a cursor accepted from a client.
const maxCursorLength = 1024

// ErrInvalidCursor is returned for cursors that were not produced by Encode.
var ErrInvalidCursor = errors.New("pagination: invalid cursor")

// Page is one page of a list.
type Page[T any] struct {
	Items []T
	// NextCursor continues the list; empty on the last page.
	NextCursor string
}

// Limit returns the page size to use for a requested size: DefaultLimit for zero
// or negative values, at most MaxLimit.
func Limit(requested int) int {
	if requested <= 0 {
		return DefaultLimit
	}
	return min(requested, MaxLimit)
}

// Encode returns the cursor for the sort key k.
func Encode(k any) string {
	b, err := json.Marshal(k)
	if err != nil {
		// Sort keys are plain structs of strings and integers.
		panic("pagination: encoding cursor: " + err.Error())
	}
	return base64.RawURLEncoding.EncodeToString(b)
}

// Decode parses a cursor produced by Encode into k. An empty cursor leaves k
// unchanged and reports false (first page).
func Decode(cursor string, k any) (bool, error) {
	if cursor == "" {
		return false, nil
	}
	if len(cursor) > maxCursorLength {
		return false, ErrInvalidCursor
	}
	b, err := base64.RawURLEncoding.DecodeString(cursor)
	if err != nil {
		return false, ErrInvalidCursor
	}
	if err := json.Unmarshal(b, k); err != nil {
		return false, ErrInvalidCursor
	}
	return true, nil
}

// Build turns the rows of a query that asked for limit+1 rows into a page: the
// extra row only signals that there is a next page. key returns the sort key of a row.
func Build[R, T any](rows []R, limit int, convert func(R) T, key func(R) any) Page[T] {
	page := Page[T]{Items: make([]T, 0, min(len(rows), limit))}
	for i := range rows {
		if i == limit {
			page.NextCursor = Encode(key(rows[i-1]))
			break
		}
		page.Items = append(page.Items, convert(rows[i]))
	}
	return page
}
