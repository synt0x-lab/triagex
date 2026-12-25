package attachment

import (
	"bytes"
	"encoding/binary"
	"errors"
	"image"
	_ "image/gif"  // registers GIF for image.DecodeConfig
	_ "image/jpeg" // registers JPEG for image.DecodeConfig
	_ "image/png"  // registers PNG for image.DecodeConfig
	"io"
	"path"
	"strings"
	"unicode"
	"unicode/utf8"

	"golang.org/x/text/unicode/norm"
)

// Kind is the group of an accepted file type.
type Kind string

// Kinds of attachments.
const (
	KindImage   Kind = "image"
	KindPDF     Kind = "pdf"
	KindText    Kind = "text"
	KindArchive Kind = "archive"
)

// fileType is one accepted type: its kind, its media type and the extensions a file
// of it may have. The type is decided by the content; the extension must agree, so
// that a downloaded file opens as what TriageX checked it to be.
type fileType struct {
	kind       Kind
	mediaType  string
	extensions []string
	magic      [][]byte
}

// binaryTypes are recognized by their first bytes.
var binaryTypes = []fileType{
	{KindImage, "image/png", []string{".png"}, [][]byte{[]byte("\x89PNG\r\n\x1a\n")}},
	{KindImage, "image/jpeg", []string{".jpg", ".jpeg"}, [][]byte{{0xff, 0xd8, 0xff}}},
	{KindImage, "image/gif", []string{".gif"}, [][]byte{[]byte("GIF87a"), []byte("GIF89a")}},
	// WebP: "RIFF" <size> "WEBP"; checked separately (the size is in between).
	{KindImage, "image/webp", []string{".webp"}, nil},
	{KindPDF, "application/pdf", []string{".pdf"}, [][]byte{[]byte("%PDF-")}},
	{KindArchive, "application/zip", []string{".zip"}, [][]byte{[]byte("PK\x03\x04"), []byte("PK\x05\x06")}},
	{KindArchive, "application/gzip", []string{".gz", ".tgz"}, [][]byte{{0x1f, 0x8b, 0x08}}},
	{KindArchive, "application/x-7z-compressed", []string{".7z"}, [][]byte{{'7', 'z', 0xbc, 0xaf, 0x27, 0x1c}}},
}

// textTypes are files of valid UTF-8 without NUL bytes, recognized by their
// extension. HTML and SVG are not among them: opened in a browser they run scripts.
var textTypes = map[string]string{
	".txt": "text/plain", ".log": "text/plain", ".md": "text/markdown", ".json": "application/json",
	".xml": "application/xml", ".csv": "text/csv", ".har": "application/json", ".yaml": "application/yaml",
	".yml": "application/yaml", ".http": "text/plain",
}

// sniffLength is how many bytes detection needs from the start of a file.
const sniffLength = 16

// maxImageSide bounds the width and height of images, so that previews cannot be
// decompression bombs for browsers.
const maxImageSide = 16_384

// Detection errors; the API answers them as 422 on the file field.
var (
	errNoExtension   = errors.New("the file name needs an extension of an accepted type")
	errNotAccepted   = errors.New("this type of file is not accepted (images, PDF, text and archives are)")
	errWrongContent  = errors.New("the content does not match the file name's extension")
	errNotText       = errors.New("is not UTF-8 text")
	errBadImage      = errors.New("is not a readable image")
	errImageTooLarge = errors.New("the image is larger than 16384 × 16384 pixels")
)

// detected is the type of an uploaded file.
type detected struct {
	kind      Kind
	mediaType string
}

// detect decides the type of a file from its name and its first bytes (head, at
// least sniffLength bytes unless the file is shorter). Text files are only
// candidates here: their whole content is checked by a textChecker.
func detect(name string, head []byte) (detected, error) {
	ext := strings.ToLower(path.Ext(name))
	if ext == "" || ext == "." {
		return detected{}, errNoExtension
	}
	byContent, isBinary := sniff(head)
	if mt, ok := textTypes[ext]; ok {
		if isBinary {
			return detected{}, errWrongContent
		}
		return detected{kind: KindText, mediaType: mt}, nil
	}
	for i := range binaryTypes {
		t := &binaryTypes[i]
		for _, e := range t.extensions {
			if e != ext {
				continue
			}
			if !isBinary || byContent.mediaType != t.mediaType {
				return detected{}, errWrongContent
			}
			return byContent, nil
		}
	}
	return detected{}, errNotAccepted
}

// sniff returns the binary type that head starts with, and whether it is one.
func sniff(head []byte) (detected, bool) {
	if len(head) >= 12 && bytes.Equal(head[:4], []byte("RIFF")) && bytes.Equal(head[8:12], []byte("WEBP")) {
		return detected{kind: KindImage, mediaType: "image/webp"}, true
	}
	for i := range binaryTypes {
		t := &binaryTypes[i]
		for _, m := range t.magic {
			if bytes.HasPrefix(head, m) {
				return detected{kind: t.kind, mediaType: t.mediaType}, true
			}
		}
	}
	return detected{}, false
}

// textChecker checks a stream for valid UTF-8 without NUL bytes, across chunk
// boundaries. A leading byte order mark is valid UTF-8 and allowed.
type textChecker struct {
	pending []byte // an incomplete rune at the end of the last chunk
	bad     bool
}

func (c *textChecker) Write(p []byte) (int, error) {
	n := len(p)
	if c.bad {
		return n, nil
	}
	if len(c.pending) > 0 {
		p = append(c.pending, p...)
		c.pending = nil
	}
	for len(p) > 0 {
		r, size := utf8.DecodeRune(p)
		if r == utf8.RuneError && size <= 1 {
			if !utf8.FullRune(p) {
				c.pending = append([]byte(nil), p...)
				return n, nil
			}
			c.bad = true
			return n, nil
		}
		if r == 0 {
			c.bad = true
			return n, nil
		}
		p = p[size:]
	}
	return n, nil
}

// valid reports whether everything written was text, after the last write.
func (c *textChecker) valid() bool { return !c.bad && len(c.pending) == 0 }

// imageSize reads the dimensions of an image of a detected type from r.
func imageSize(mediaType string, r io.Reader) (width, height int, err error) {
	if mediaType == "image/webp" {
		width, height, err = webpSize(r)
	} else {
		var cfg image.Config
		cfg, _, err = image.DecodeConfig(r)
		width, height = cfg.Width, cfg.Height
	}
	if err != nil || width <= 0 || height <= 0 {
		return 0, 0, errBadImage
	}
	if width > maxImageSide || height > maxImageSide {
		return 0, 0, errImageTooLarge
	}
	return width, height, nil
}

// webpSize reads the canvas size of a WebP file (RIFF container; lossy VP8, lossless
// VP8L or extended VP8X), without decoding it: the standard library has no WebP
// decoder, and the size is all TriageX needs.
func webpSize(r io.Reader) (int, int, error) {
	var b [30]byte
	if _, err := io.ReadFull(r, b[:]); err != nil {
		return 0, 0, errBadImage
	}
	if !bytes.Equal(b[0:4], []byte("RIFF")) || !bytes.Equal(b[8:12], []byte("WEBP")) {
		return 0, 0, errBadImage
	}
	chunk := b[20:]
	switch string(b[12:16]) {
	case "VP8 ":
		// Frame tag (3 bytes), start code 9d 01 2a, then 14-bit width and height.
		if chunk[3] != 0x9d || chunk[4] != 0x01 || chunk[5] != 0x2a {
			return 0, 0, errBadImage
		}
		w := int(binary.LittleEndian.Uint16(chunk[6:8]) & 0x3fff)
		h := int(binary.LittleEndian.Uint16(chunk[8:10]) & 0x3fff)
		return w, h, nil
	case "VP8L":
		// Signature 0x2f, then 14 bits width-1 and 14 bits height-1.
		if chunk[0] != 0x2f {
			return 0, 0, errBadImage
		}
		v := binary.LittleEndian.Uint32(chunk[1:5])
		return int(v&0x3fff) + 1, int((v>>14)&0x3fff) + 1, nil
	case "VP8X":
		// Flags (4 bytes), then 24-bit canvas width-1 and height-1.
		w := int(chunk[4]) | int(chunk[5])<<8 | int(chunk[6])<<16
		h := int(chunk[7]) | int(chunk[8])<<8 | int(chunk[9])<<16
		return w + 1, h + 1, nil
	default:
		return 0, 0, errBadImage
	}
}

// maxFileName bounds file names (characters, as the column).
const maxFileName = 255

// errBadName is returned for names that are empty after cleaning.
var errBadName = errors.New("is required")

// cleanFileName returns the base name of a client's file name: path components
// (either separator) removed, Unicode in NFC, control and format characters (such as
// right-to-left overrides that disguise an extension) removed, surrounding spaces and
// dots trimmed, and at most 255 characters, keeping the extension.
func cleanFileName(name string) (string, error) {
	if i := strings.LastIndexAny(name, `/\`); i >= 0 {
		name = name[i+1:]
	}
	name = norm.NFC.String(strings.ToValidUTF8(name, ""))
	name = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) || unicode.Is(unicode.Cf, r) {
			return -1
		}
		return r
	}, name)
	name = strings.Trim(name, " .")
	if name == "" {
		return "", errBadName
	}
	if utf8.RuneCountInString(name) > maxFileName {
		ext := path.Ext(name)
		if utf8.RuneCountInString(ext) > 16 {
			ext = ""
		}
		runes := []rune(strings.TrimSuffix(name, ext))
		name = string(runes[:maxFileName-utf8.RuneCountInString(ext)]) + ext
	}
	return name, nil
}
