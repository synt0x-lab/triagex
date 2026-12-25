package pagination

import (
	"errors"
	"strconv"
	"testing"
)

type key struct {
	Name string `json:"n"`
	ID   int64  `json:"i"`
}

func TestCursorRoundTrip(t *testing.T) {
	t.Parallel()
	in := key{Name: "Payments ü", ID: 42}
	var out key
	ok, err := Decode(Encode(in), &out)
	if err != nil || !ok || out != in {
		t.Fatalf("Decode(Encode(%+v)) = %+v, %v, %v", in, out, ok, err)
	}

	ok, err = Decode("", &out)
	if err != nil || ok {
		t.Errorf("Decode(\"\") = %v, %v, want first page", ok, err)
	}
}

func TestDecodeRejectsGarbage(t *testing.T) {
	t.Parallel()
	for _, c := range []string{"!!!", "bm90IGpzb24", string(make([]byte, 2000))} {
		var k key
		if _, err := Decode(c, &k); !errors.Is(err, ErrInvalidCursor) {
			t.Errorf("Decode(%.10q) error = %v, want ErrInvalidCursor", c, err)
		}
	}
}

func TestLimit(t *testing.T) {
	t.Parallel()
	for in, want := range map[int]int{-1: DefaultLimit, 0: DefaultLimit, 10: 10, MaxLimit + 1: MaxLimit} {
		if got := Limit(in); got != want {
			t.Errorf("Limit(%d) = %d, want %d", in, got, want)
		}
	}
}

func TestBuild(t *testing.T) {
	t.Parallel()
	rows := []int{1, 2, 3}
	conv := strconv.Itoa
	keyOf := func(r int) any { return key{ID: int64(r)} }

	page := Build(rows, 2, conv, keyOf)
	if len(page.Items) != 2 || page.Items[1] != "2" || page.NextCursor == "" {
		t.Fatalf("Build(3 rows, limit 2) = %+v", page)
	}
	var k key
	if _, err := Decode(page.NextCursor, &k); err != nil || k.ID != 2 {
		t.Errorf("next cursor = %+v, %v, want after ID 2", k, err)
	}

	last := Build(rows, 3, conv, keyOf)
	if len(last.Items) != 3 || last.NextCursor != "" {
		t.Errorf("Build(3 rows, limit 3) = %+v, want last page", last)
	}
}
