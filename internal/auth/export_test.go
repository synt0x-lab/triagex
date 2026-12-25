package auth

import "fmt"

// CountDerivations makes h call count with the Argon2id parameters of every password
// derivation. It must be set before h is used.
func CountDerivations(h *PasswordHasher, count func(params string)) {
	h.derived = func(p argonParams) {
		count(fmt.Sprintf("m=%d,t=%d,p=%d,salt=%d,key=%d", p.memory, p.time, p.threads, p.saltLen, p.keyLen))
	}
}
