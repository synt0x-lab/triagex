// Command commonpasswords generates internal/auth/common_passwords.bin, the embedded
// list of common passwords that new passwords are checked against.
//
// The source is a pinned file of SecLists (MIT license). The script refuses any other
// content, so the list in the repository can be reproduced and reviewed:
//
//	curl -fsSLo top.txt https://raw.githubusercontent.com/danielmiessler/SecLists/1a7bb9127eca9e6ff2fc0301c597fe6e16a0cb56/Passwords/Common-Credentials/100k-most-used-passwords-NCSC.txt
//	go run ./scripts/commonpasswords -source top.txt
//
// Every password of at least 8 characters (the lowest minimum length the policy
// allows; shorter ones are rejected anyway) is normalized like a password check does
// (NFKC, lower case) and stored as the first 8 bytes of its SHA-256, sorted and
// without duplicates. A false match needs a 64-bit collision with one of the listed
// passwords. Lower-casing makes "Password1" and "PASSWORD1" match "password1".
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"flag"
	"fmt"
	"os"
	"strings"

	"github.com/synt0x-lab/triagex/internal/auth"
)

// sourceSHA256 is the SHA-256 of SecLists' Passwords/Common-Credentials/
// 100k-most-used-passwords-NCSC.txt at commit 1a7bb9127eca9e6ff2fc0301c597fe6e16a0cb56
// (2025-11-19), 99,839 passwords.
const sourceSHA256 = "c2e5696882c603b76bb67a47ee970897e5a76fc4c3f5547abe3d0ca340c576e0"

func main() {
	source := flag.String("source", "", "the downloaded SecLists file")
	out := flag.String("out", "internal/auth/common_passwords.bin", "output file")
	flag.Parse()
	if err := run(*source, *out); err != nil {
		fmt.Fprintln(os.Stderr, "commonpasswords:", err)
		os.Exit(1)
	}
}

func run(source, out string) error {
	if source == "" {
		return errors.New("-source is required (see the package documentation)")
	}
	b, err := os.ReadFile(source) //nolint:gosec // G304: a path given by the developer.
	if err != nil {
		return err
	}
	if sum := sha256.Sum256(b); hex.EncodeToString(sum[:]) != sourceSHA256 {
		return fmt.Errorf("%s has SHA-256 %x, want %s: not the pinned source", source, sum, sourceSHA256)
	}
	var passwords []string
	sc := bufio.NewScanner(bytes.NewReader(b))
	for sc.Scan() {
		if p := strings.TrimRight(sc.Text(), "\r"); p != "" {
			passwords = append(passwords, p)
		}
	}
	if err := sc.Err(); err != nil {
		return err
	}
	list := auth.BuildCommonPasswordList(passwords, 8)
	if err := os.WriteFile(out, list, 0o644); err != nil { //nolint:gosec // G306: public data.
		return err
	}
	fmt.Printf("%d of %d passwords written to %s (%d bytes)\n", len(list)/auth.CommonPasswordDigestSize, len(passwords), out, len(list))
	return nil
}
