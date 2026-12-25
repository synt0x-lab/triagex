package auth

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"database/sql"
	"encoding/base32"
	"encoding/binary"
	"errors"
	"fmt"
	"hash/crc32"
	"log/slog"
	"strings"

	"github.com/synt0x-lab/triagex/internal/auth/db"
	"github.com/synt0x-lab/triagex/internal/platform/requestmeta"
)

// API tokens look like "tgx_" + 26 random base32 characters (130 bits
// from crypto/rand.Text) + a 7-character base32 CRC-32 of everything before it.
// The prefix lets secret scanners find leaked tokens, the checksum lets them (and
// the server, before any database lookup) tell real tokens from random strings.
const (
	// APITokenPrefix starts every API token.
	APITokenPrefix      = "tgx_"
	apiTokenRandomLen   = 26
	apiTokenChecksumLen = 7
	// APITokenLength is the length of an API token.
	APITokenLength = len(APITokenPrefix) + apiTokenRandomLen + apiTokenChecksumLen
	// apiTokenHintLen is how much of a token is stored to recognize it in the UI.
	apiTokenHintLen = len(APITokenPrefix) + 4
)

// checksumEncoding is the alphabet of crypto/rand.Text without padding.
var checksumEncoding = base32.StdEncoding.WithPadding(base32.NoPadding)

// NewAPIToken returns a new API token, the hash under which it is stored and a
// short hint that identifies it without revealing it. The token itself must only
// be shown to the user once and never be stored.
func NewAPIToken() (token string, hash []byte, hint string) {
	body := APITokenPrefix + rand.Text()
	token = body + apiTokenChecksum(body)
	return token, apiTokenHash(token), token[:apiTokenHintLen]
}

// ParseAPIToken checks the format and checksum of a token received from a
// client and returns its storage hash.
func ParseAPIToken(token string) ([]byte, bool) {
	if len(token) != APITokenLength || !strings.HasPrefix(token, APITokenPrefix) {
		return nil, false
	}
	body, sum := token[:len(token)-apiTokenChecksumLen], token[len(token)-apiTokenChecksumLen:]
	for _, c := range token[len(APITokenPrefix):] {
		if (c < 'A' || c > 'Z') && (c < '2' || c > '7') {
			return nil, false
		}
	}
	if apiTokenChecksum(body) != sum {
		return nil, false
	}
	return apiTokenHash(token), true
}

func apiTokenChecksum(body string) string {
	var b [4]byte
	binary.BigEndian.PutUint32(b[:], crc32.ChecksumIEEE([]byte(body)))
	return checksumEncoding.EncodeToString(b[:])
}

// apiTokenHash is the storage key of a token. Tokens have full entropy, so a fast
// hash suffices; read access to the table does not reveal usable tokens.
func apiTokenHash(token string) []byte {
	sum := sha256.Sum256([]byte(token))
	return sum[:]
}

// AuthenticateToken resolves an API token to the service account it belongs to.
// It returns ErrUnauthenticated for malformed, unknown and expired tokens and for
// tokens of disabled service accounts.
func (s *Service) AuthenticateToken(ctx context.Context, token string) (Principal, error) {
	hash, ok := ParseAPIToken(token)
	if !ok {
		return Principal{}, ErrUnauthenticated
	}
	now := s.now()
	q := db.New(s.db)
	row, err := q.GetActiveAPIToken(ctx, db.GetActiveAPITokenParams{TokenHash: hash, Now: now})
	if errors.Is(err, sql.ErrNoRows) {
		return Principal{}, ErrUnauthenticated
	}
	if err != nil {
		return Principal{}, fmt.Errorf("auth: reading API token: %w", err)
	}

	if !row.LastUsedAt.Valid || now.Sub(row.LastUsedAt.Time) >= touchInterval {
		// Best effort, like session activity.
		err := q.TouchAPIToken(ctx, db.TouchAPITokenParams{
			LastUsedAt: sql.NullTime{Time: now, Valid: true},
			LastUsedIp: truncate(requestmeta.From(ctx).ClientIP, maxClientIPLength),
			ID:         row.ID,
		})
		if err != nil {
			s.logger.WarnContext(ctx, "recording API token use failed", slog.Any("error", err))
		}
	}
	return Principal{
		UserID:         row.UserID,
		Username:       row.Username,
		DisplayName:    row.DisplayName,
		ServiceAccount: true,
		TokenID:        row.ID,
	}, nil
}
