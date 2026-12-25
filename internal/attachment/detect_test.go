package attachment

import (
	"bytes"
	"encoding/binary"
	"errors"
	"hash/crc32"
	"image"
	"image/color"
	"image/gif"
	"image/jpeg"
	"image/png"
	"strings"
	"testing"
	"unicode/utf8"
)

func encodedImage(t *testing.T, format string, w, h int) []byte {
	t.Helper()
	img := image.NewPaletted(image.Rect(0, 0, w, h), color.Palette{color.Black, color.White})
	var buf bytes.Buffer
	var err error
	switch format {
	case "png":
		err = png.Encode(&buf, img)
	case "jpeg":
		err = jpeg.Encode(&buf, img, nil)
	case "gif":
		err = gif.Encode(&buf, img, nil)
	}
	if err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// webp builds the header of a WebP file with one chunk.
func webp(chunk string, payload []byte) []byte {
	var b bytes.Buffer
	b.WriteString("RIFF")
	_ = binary.Write(&b, binary.LittleEndian, uint32(4+8+len(payload)))
	b.WriteString("WEBP")
	b.WriteString(chunk)
	_ = binary.Write(&b, binary.LittleEndian, uint32(len(payload)))
	b.Write(payload)
	for b.Len() < 40 {
		b.WriteByte(0)
	}
	return b.Bytes()
}

func TestDetect(t *testing.T) {
	pngData := encodedImage(t, "png", 2, 2)
	tests := []struct {
		name    string
		file    string
		content []byte
		want    string // media type, or "" for an error
		err     error
	}{
		{"png", "shot.png", pngData, "image/png", nil},
		{"png upper-case extension", "SHOT.PNG", pngData, "image/png", nil},
		{"jpeg", "photo.jpeg", encodedImage(t, "jpeg", 2, 2), "image/jpeg", nil},
		{"jpg", "photo.jpg", encodedImage(t, "jpeg", 2, 2), "image/jpeg", nil},
		{"gif", "anim.gif", encodedImage(t, "gif", 2, 2), "image/gif", nil},
		{"webp", "x.webp", webp("VP8L", []byte{0x2f, 0, 0, 0, 0}), "image/webp", nil},
		{"pdf", "report.pdf", []byte("%PDF-1.7\n..."), "application/pdf", nil},
		{"zip", "poc.zip", []byte("PK\x03\x04rest of the archive"), "application/zip", nil},
		{"empty zip", "empty.zip", []byte("PK\x05\x06\x00\x00\x00\x00"), "application/zip", nil},
		{"gzip", "logs.tgz", []byte{0x1f, 0x8b, 0x08, 0, 0, 0, 0, 0, 0, 0}, "application/gzip", nil},
		{"7z", "a.7z", []byte{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c, 0, 4}, "application/x-7z-compressed", nil},
		{"text", "notes.txt", []byte("hello"), "text/plain", nil},
		{"json", "req.har", []byte(`{"log":{}}`), "application/json", nil},
		{"markdown", "README.md", []byte("# x"), "text/markdown", nil},

		{"no extension", "Makefile", []byte("all:"), "", errNoExtension},
		{"trailing dot", "file.", []byte("x"), "", errNoExtension},
		{"svg", "logo.svg", []byte("<svg xmlns='http://www.w3.org/2000/svg'/>"), "", errNotAccepted},
		{"html", "page.html", []byte("<html><script>alert(1)</script>"), "", errNotAccepted},
		{"htm", "page.htm", []byte("<html>"), "", errNotAccepted},
		{"executable", "tool.exe", []byte("MZ\x90\x00"), "", errNotAccepted},
		{"docx is a zip but not accepted", "report.docx", []byte("PK\x03\x04"), "", errNotAccepted},
		{"png content named txt", "notes.txt", pngData, "", errWrongContent},
		{"zip named log", "app.log", []byte("PK\x03\x04"), "", errWrongContent},
		{"html named png", "shot.png", []byte("<html><script>alert(1)</script>"), "", errWrongContent},
		{"jpeg named png", "shot.png", encodedImage(t, "jpeg", 2, 2), "", errWrongContent},
		{"pdf named zip", "a.zip", []byte("%PDF-1.4"), "", errWrongContent},
		{"svg named png", "logo.png", []byte("<svg/>"), "", errWrongContent},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			head := tt.content
			if len(head) > sniffLength {
				head = head[:sniffLength]
			}
			got, err := detect(tt.file, head)
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("detect(%q) = %v, %v; want error %v", tt.file, got, err, tt.err)
				}
				return
			}
			if err != nil || got.mediaType != tt.want {
				t.Fatalf("detect(%q) = %v, %v; want %s", tt.file, got, err, tt.want)
			}
		})
	}
}

func TestTextChecker(t *testing.T) {
	euro := "€" // three bytes
	tests := []struct {
		name   string
		chunks []string
		valid  bool
	}{
		{"ascii", []string{"hello\nworld"}, true},
		{"byte order mark", []string{"\ufeffhello"}, true},
		{"rune split across chunks", []string{"a" + euro[:1], euro[1:2], euro[2:] + "b"}, true},
		{"truncated rune at the end", []string{"a" + euro[:2]}, false},
		{"invalid byte", []string{"a\xffb"}, false},
		{"NUL byte", []string{"a\x00b"}, false},
		{"UTF-16", []string{"\xff\xfeh\x00i\x00"}, false},
		{"overlong encoding", []string{"\xc0\xaf"}, false},
		{"surrogate", []string{"\xed\xa0\x80"}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var c textChecker
			for _, chunk := range tt.chunks {
				if _, err := c.Write([]byte(chunk)); err != nil {
					t.Fatal(err)
				}
			}
			if c.valid() != tt.valid {
				t.Fatalf("valid() = %v, want %v", c.valid(), tt.valid)
			}
		})
	}
}

func TestImageSize(t *testing.T) {
	vp8 := []byte{0, 0, 0, 0x9d, 0x01, 0x2a, 0, 0, 0, 0}
	binary.LittleEndian.PutUint16(vp8[6:], 640)
	binary.LittleEndian.PutUint16(vp8[8:], 480)
	vp8l := make([]byte, 5)
	vp8l[0] = 0x2f
	binary.LittleEndian.PutUint32(vp8l[1:], uint32(1023)|uint32(767)<<14) // 1024 × 768
	vp8x := make([]byte, 10)
	vp8x[4], vp8x[5], vp8x[6] = 0xff, 0x0f, 0 // 4096 wide (stored minus one)
	vp8x[7], vp8x[8], vp8x[9] = 0xff, 0x07, 0 // 2048 high
	huge := make([]byte, 10)
	huge[4], huge[5], huge[6] = 0xff, 0xff, 0x00 // width 65536

	tests := []struct {
		name      string
		mediaType string
		data      []byte
		w, h      int
		err       error
	}{
		{"png", "image/png", encodedImage(t, "png", 3, 5), 3, 5, nil},
		{"jpeg", "image/jpeg", encodedImage(t, "jpeg", 7, 2), 7, 2, nil},
		{"gif", "image/gif", encodedImage(t, "gif", 4, 4), 4, 4, nil},
		{"webp lossy", "image/webp", webp("VP8 ", vp8), 640, 480, nil},
		{"webp lossless", "image/webp", webp("VP8L", vp8l), 1024, 768, nil},
		{"webp extended", "image/webp", webp("VP8X", vp8x), 4096, 2048, nil},
		{"webp too large", "image/webp", webp("VP8X", huge), 0, 0, errImageTooLarge},
		{"webp unknown chunk", "image/webp", webp("ALPH", vp8x), 0, 0, errBadImage},
		{"truncated png", "image/png", encodedImage(t, "png", 3, 5)[:20], 0, 0, errBadImage},
		{"png header only", "image/png", []byte("\x89PNG\r\n\x1a\n"), 0, 0, errBadImage},
		{"truncated webp", "image/webp", []byte("RIFF\x00\x00\x00\x00WEBP"), 0, 0, errBadImage},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			w, h, err := imageSize(tt.mediaType, bytes.NewReader(tt.data))
			if tt.err != nil {
				if !errors.Is(err, tt.err) {
					t.Fatalf("imageSize = %d, %d, %v; want %v", w, h, err, tt.err)
				}
				return
			}
			if err != nil || w != tt.w || h != tt.h {
				t.Fatalf("imageSize = %d, %d, %v; want %d × %d", w, h, err, tt.w, tt.h)
			}
		})
	}
}

func TestImageTooLargePNG(t *testing.T) {
	// A PNG header claiming 20,000 × 10 pixels: refused from the header alone.
	data := encodedImage(t, "png", 1, 1)
	binary.BigEndian.PutUint32(data[16:20], 20_000)
	binary.BigEndian.PutUint32(data[29:33], crc32.ChecksumIEEE(data[12:29])) // the IHDR chunk's CRC
	if _, _, err := imageSize("image/png", bytes.NewReader(data)); !errors.Is(err, errImageTooLarge) {
		t.Fatalf("err = %v, want errImageTooLarge", err)
	}
}

func TestCleanFileName(t *testing.T) {
	long := strings.Repeat("a", 300) + ".png"
	tests := []struct {
		in, want string
		err      bool
	}{
		{"shot.png", "shot.png", false},
		{"C:\\Users\\me\\Desktop\\shot.png", "shot.png", false},
		{"../../etc/passwd.txt", "passwd.txt", false},
		{"/abs/path/notes.md", "notes.md", false},
		{"  spaced.txt  ", "spaced.txt", false},
		{"tab\there.txt", "tabhere.txt", false},
		// U+202E RIGHT-TO-LEFT OVERRIDE would display "exe.png" as "gnp.exe".
		{"invoice\u202Egnp.exe", "invoicegnp.exe", false},
		{"zero\u200Bwidth.txt", "zerowidth.txt", false},
		{"e\u0301.txt", "\u00e9.txt", false}, // NFC
		{"bad\xffutf8.txt", "badutf8.txt", false},
		{"...", "", true},
		{"dir/", "", true},
		{"", "", true},
		{long, strings.Repeat("a", 251) + ".png", false},
	}
	for _, tt := range tests {
		got, err := cleanFileName(tt.in)
		if (err != nil) != tt.err || got != tt.want {
			t.Errorf("cleanFileName(%q) = %q, %v; want %q (error %v)", tt.in, got, err, tt.want, tt.err)
		}
	}
}

func FuzzDetect(f *testing.F) {
	f.Add("a.png", []byte("\x89PNG\r\n\x1a\n"))
	f.Add("a.txt", []byte("hello"))
	f.Add("a.webp", []byte("RIFF\x00\x00\x00\x00WEBPVP8X"))
	f.Add("x\u202Egnp.exe", []byte("MZ"))
	f.Fuzz(func(t *testing.T, name string, data []byte) {
		clean, err := cleanFileName(name)
		if err != nil {
			return
		}
		if !utf8.ValidString(clean) || strings.ContainsAny(clean, "/\\\x00") || utf8.RuneCountInString(clean) > maxFileName {
			t.Fatalf("cleanFileName(%q) = %q", name, clean)
		}
		head := data
		if len(head) > sniffLength {
			head = head[:sniffLength]
		}
		got, err := detect(clean, head)
		if err != nil {
			return
		}
		ext := strings.ToLower(clean[strings.LastIndex(clean, "."):])
		if ext == ".svg" || ext == ".html" || ext == ".htm" || ext == ".exe" {
			t.Fatalf("detect accepted %q as %v", clean, got)
		}
		if got.kind == KindImage {
			_, _, _ = imageSize(got.mediaType, bytes.NewReader(data)) // must not panic
		}
	})
}
