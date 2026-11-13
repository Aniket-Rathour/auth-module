// Command authkeygen creates an Ed25519 signing key pair for the token package.
//
//	go run ./cmd/authkeygen -id 2030-01 -out ./keys
//
// It writes <id>.key (private, mode 0600) and <id>.pub, and refuses to overwrite
// anything. Keep the .key file out of the repository: see docs/runbook.md for rotation.
package main

import (
	"crypto/ed25519"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"

	"github.com/Aniket-Rathour/auth-module/token"
)

func main() {
	id := flag.String("id", "", "key id that goes in the token header, for example 2030-01 (letters, digits, - and _)")
	out := flag.String("out", ".", "directory to write the key files to")
	flag.Parse()
	if err := run(*id, *out); err != nil {
		fmt.Fprintln(os.Stderr, "authkeygen:", err)
		os.Exit(1)
	}
}

func run(id, dir string) error {
	if !regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`).MatchString(id) {
		return fmt.Errorf("-id is required and may only contain letters, digits, - and _")
	}
	key, err := token.GenerateKey(id)
	if err != nil {
		return err
	}
	priv, err := token.MarshalPrivateKeyPEM(key.Private)
	if err != nil {
		return err
	}
	pub, err := token.MarshalPublicKeyPEM(key.Private.Public().(ed25519.PublicKey))
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	privPath, pubPath := filepath.Join(dir, id+".key"), filepath.Join(dir, id+".pub")
	if err := writeNew(privPath, priv, 0o600); err != nil {
		return err
	}
	if err := writeNew(pubPath, pub, 0o644); err != nil {
		return err
	}
	fmt.Printf("wrote %s (keep secret) and %s\n", privPath, pubPath)
	return nil
}

// writeNew creates the file and fails if it already exists, so a key is never replaced by accident.
func writeNew(path string, data []byte, mode os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, mode)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
