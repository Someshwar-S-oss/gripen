package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
)

// keygen writes a new ed25519 signing key (base64 seed) and prints the
// public key to build into the binary.
func keygen(args []string) error {
	if len(args) != 1 {
		return errors.New("usage: gripen keygen KEYFILE")
	}
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(args[0], os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	fmt.Fprintln(f, base64.StdEncoding.EncodeToString(priv.Seed()))
	if err := f.Close(); err != nil {
		return err
	}
	pk := base64.StdEncoding.EncodeToString(pub)
	fmt.Printf("Signing key written to %s. Keep it offline; anyone with it can push updates.\n\nPublic key: %s\n\nBuild with:\n  go build -ldflags \"-X main.version=v0.1.0 -X main.updateKey=%s -X main.updateURL=https://example.com/gripen\" ./cmd/gripen\n", args[0], pk, pk)
	return nil
}

// sign publishes binaries: copies them into --out with a manifest pinning
// their hashes, and signs the manifest.
func sign(args []string) error {
	fs := flag.NewFlagSet("sign", flag.ExitOnError)
	keyFile := fs.String("key", "", "signing key from gripen keygen")
	ver := fs.String("version", "", "release version, e.g. v0.3.0")
	out := fs.String("out", "release", "output directory")
	fs.Parse(args)
	if *keyFile == "" || !strings.HasPrefix(*ver, "v") || fs.NArg() == 0 {
		return errors.New("usage: gripen sign --key KEYFILE --version vX.Y.Z --out DIR linux-amd64=PATH [linux-arm64=PATH]")
	}
	b, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	seed, err := base64.StdEncoding.DecodeString(strings.TrimSpace(string(b)))
	if err != nil || len(seed) != ed25519.SeedSize {
		return errors.New("bad key file")
	}
	priv := ed25519.NewKeyFromSeed(seed)
	if err := os.MkdirAll(*out, 0o755); err != nil {
		return err
	}
	type file struct {
		Name   string `json:"name"`
		SHA256 string `json:"sha256"`
		Size   int64  `json:"size"`
	}
	man := struct {
		Version string          `json:"version"`
		Files   map[string]file `json:"files"`
	}{*ver, map[string]file{}}
	for _, a := range fs.Args() {
		platform, path, ok := strings.Cut(a, "=")
		if !ok || (platform != "linux-amd64" && platform != "linux-arm64") {
			return fmt.Errorf("bad argument %q: want linux-amd64=PATH", a)
		}
		name := "gripen-" + platform
		in, err := os.Open(path)
		if err != nil {
			return err
		}
		dst, err := os.Create(filepath.Join(*out, name))
		if err != nil {
			in.Close()
			return err
		}
		h := sha256.New()
		n, err := io.Copy(io.MultiWriter(dst, h), in)
		in.Close()
		if cerr := dst.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			return err
		}
		man.Files[platform] = file{name, hex.EncodeToString(h.Sum(nil)), n}
	}
	body, _ := json.MarshalIndent(man, "", "  ")
	if err := os.WriteFile(filepath.Join(*out, "manifest.json"), body, 0o644); err != nil {
		return err
	}
	sig := base64.StdEncoding.EncodeToString(ed25519.Sign(priv, body))
	if err := os.WriteFile(filepath.Join(*out, "manifest.json.sig"), []byte(sig+"\n"), 0o644); err != nil {
		return err
	}
	fmt.Printf("Signed %s in %s. Upload the folder's contents to your update URL.\n", *ver, *out)
	return nil
}
