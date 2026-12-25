package config

import (
	"fmt"
	"strconv"
	"strings"
)

// ByteSize is a size in bytes. In configuration files and environment variables it
// can be written as a plain number of bytes or with a binary unit: "512KiB",
// "256MiB", "1GiB" (KB, MB and GB are accepted as the same binary units).
type ByteSize int64

// Binary size units.
const (
	KiB ByteSize = 1 << 10
	MiB ByteSize = 1 << 20
	GiB ByteSize = 1 << 30
)

var byteUnits = []struct {
	suffixes []string
	factor   ByteSize
}{
	{[]string{"GIB", "GB", "G"}, GiB},
	{[]string{"MIB", "MB", "M"}, MiB},
	{[]string{"KIB", "KB", "K"}, KiB},
	{[]string{"B"}, 1},
}

// UnmarshalText implements encoding.TextUnmarshaler.
func (b *ByteSize) UnmarshalText(text []byte) error {
	s, factor := splitUnit(strings.ToUpper(strings.ReplaceAll(strings.TrimSpace(string(text)), " ", "")))
	n, err := strconv.ParseInt(s, 10, 64)
	if err != nil || n < 0 || n > int64(1<<62)/int64(factor) {
		return fmt.Errorf("invalid size %q (use bytes or a unit such as 256MiB)", string(text))
	}
	*b = ByteSize(n) * factor
	return nil
}

// splitUnit separates the number from its unit suffix.
func splitUnit(s string) (string, ByteSize) {
	for _, u := range byteUnits {
		for _, suffix := range u.suffixes {
			if rest, ok := strings.CutSuffix(s, suffix); ok {
				return rest, u.factor
			}
		}
	}
	return s, 1
}

// String formats the size with the largest exact binary unit.
func (b ByteSize) String() string {
	switch {
	case b != 0 && b%GiB == 0:
		return strconv.FormatInt(int64(b/GiB), 10) + "GiB"
	case b != 0 && b%MiB == 0:
		return strconv.FormatInt(int64(b/MiB), 10) + "MiB"
	case b != 0 && b%KiB == 0:
		return strconv.FormatInt(int64(b/KiB), 10) + "KiB"
	default:
		return strconv.FormatInt(int64(b), 10) + "B"
	}
}
