package jwk

import (
	"bytes"
	"crypto/ed25519"
	"crypto/mldsa"
	"crypto/rand"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/keygen"
	"github.com/charmbracelet/soft-serve/pkg/config"
	"github.com/golang-jwt/jwt/v5"
)

func TestMLDSARegistered(t *testing.T) {
	m := jwt.GetSigningMethod("ML-DSA-65")
	if m == nil {
		t.Fatal("ML-DSA-65 signing method is not registered")
	}
	if m.Alg() != "ML-DSA-65" {
		t.Fatalf("got alg %q, want %q", m.Alg(), "ML-DSA-65")
	}
}

func TestMLDSASignVerifyAndRejections(t *testing.T) {
	sk, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	otherSK, err := mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		t.Fatalf("generate other key: %v", err)
	}
	edPub, edPriv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("generate ed25519 key: %v", err)
	}

	claims := jwt.RegisteredClaims{
		Subject:   "alice#1",
		Issuer:    "http://localhost:23232",
		Audience:  jwt.ClaimStrings{"repo"},
		IssuedAt:  jwt.NewNumericDate(time.Now()),
		ExpiresAt: jwt.NewNumericDate(time.Now().Add(time.Hour)),
	}

	tok := jwt.NewWithClaims(SigningMethodMLDSA65, claims)
	signed, err := tok.SignedString(sk)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	parsed, err := jwt.ParseWithClaims(signed, &jwt.RegisteredClaims{}, func(_ *jwt.Token) (any, error) {
		return sk.PublicKey(), nil
	})
	if err != nil || !parsed.Valid {
		t.Fatalf("verify valid ML-DSA-65 token: err=%v valid=%v", err, parsed != nil && parsed.Valid)
	}

	// Tampered signature must fail.
	parts := strings.Split(signed, ".")
	if len(parts) != 3 {
		t.Fatalf("unexpected JWT format: %d parts", len(parts))
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		t.Fatalf("decode signature: %v", err)
	}
	sigBytes[0] ^= 0xff
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sigBytes)
	if _, err := jwt.ParseWithClaims(tampered, &jwt.RegisteredClaims{}, func(_ *jwt.Token) (any, error) {
		return sk.PublicKey(), nil
	}); err == nil {
		t.Fatal("expected tampered ML-DSA-65 token to fail verification")
	}

	// Wrong ML-DSA key must fail.
	if _, err := jwt.ParseWithClaims(signed, &jwt.RegisteredClaims{}, func(_ *jwt.Token) (any, error) {
		return otherSK.PublicKey(), nil
	}); err == nil {
		t.Fatal("expected verification with wrong ML-DSA key to fail")
	}

	// Wrong key type on verify must fail.
	if _, err := jwt.ParseWithClaims(signed, &jwt.RegisteredClaims{}, func(_ *jwt.Token) (any, error) {
		return edPub, nil
	}); !errors.Is(err, jwt.ErrInvalidKeyType) {
		t.Fatalf("verify with Ed25519 key: got %v, want ErrInvalidKeyType", err)
	}

	// Wrong key type on sign must fail.
	if _, err := tok.SignedString(edPriv); !errors.Is(err, jwt.ErrInvalidKeyType) {
		t.Fatalf("sign with Ed25519 key: got %v, want ErrInvalidKeyType", err)
	}
}

func TestMLDSAKeyPersistence(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "ssh", "mldsa65_key")

	if _, err := LoadMLDSAKey(path); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("load missing key: got %v, want os.ErrNotExist", err)
	}

	sk1, err := LoadOrCreateMLDSAKey(path)
	if err != nil {
		t.Fatalf("create key: %v", err)
	}

	sk2, err := LoadOrCreateMLDSAKey(path)
	if err != nil {
		t.Fatalf("reload key: %v", err)
	}

	if !bytes.Equal(sk1.Bytes(), sk2.Bytes()) {
		t.Fatal("reloaded key seed does not match original")
	}

	info, err := os.Stat(path)
	if err != nil {
		t.Fatalf("stat key: %v", err)
	}
	if runtime.GOOS != "windows" { // Windows has no Unix file modes: Perm() reports 0666 there
		if perm := info.Mode().Perm(); perm != 0o600 {
			t.Fatalf("key permissions = %o, want 0600", perm)
		}
	}

	badPath := filepath.Join(dir, "bad_key")
	if err := os.WriteFile(badPath, []byte("not a valid pem"), 0o600); err != nil {
		t.Fatalf("write bad key: %v", err)
	}
	if _, err := LoadMLDSAKey(badPath); !errors.Is(err, ErrInvalidMLDSAKey) {
		t.Fatalf("load bad key: got %v, want ErrInvalidMLDSAKey", err)
	}
}

func TestNewPairSwitchDefaultOffAndOn(t *testing.T) {
	dir := t.TempDir()
	cfg := config.DefaultConfig()
	cfg.DataPath = dir
	cfg.SSH.KeyPath = filepath.Join(dir, "ssh", "host_ed25519")
	cfg.JWT.MLDSAKeyPath = filepath.Join(dir, "ssh", "jwt_mldsa65")

	if cfg.JWT.MLDSAEnabled {
		t.Fatal("expected JWT.MLDSAEnabled to default to false")
	}

	sshKP, err := keygen.New(cfg.SSH.KeyPath, keygen.WithKeyType(keygen.Ed25519), keygen.WithWrite())
	if err != nil {
		t.Fatalf("create ssh key: %v", err)
	}

	// With the switch off, signing is byte-for-byte identical to Ed25519.
	pair, err := NewPair(cfg)
	if err != nil {
		t.Fatalf("NewPair (off): %v", err)
	}
	if pair.SigningMethod().Alg() != SigningMethod.Alg() {
		t.Fatalf("got alg %q, want %q", pair.SigningMethod().Alg(), SigningMethod.Alg())
	}
	if _, err := os.Stat(cfg.JWT.MLDSAKeyPath); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("ML-DSA key file should not be created when switch is off: %v", err)
	}

	now := time.Now().Truncate(time.Second)
	claims := jwt.RegisteredClaims{
		Subject:   "alice#1",
		Issuer:    cfg.HTTP.PublicURL,
		Audience:  jwt.ClaimStrings{"repo"},
		IssuedAt:  jwt.NewNumericDate(now),
		NotBefore: jwt.NewNumericDate(now),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
	}

	tok1 := jwt.NewWithClaims(pair.SigningMethod(), claims)
	tok1.Header["kid"] = pair.JWK().KeyID
	signed1, err := tok1.SignedString(pair.PrivateKey())
	if err != nil {
		t.Fatalf("sign via NewPair: %v", err)
	}

	tok2 := jwt.NewWithClaims(SigningMethod, claims)
	tok2.Header["kid"] = pair.JWK().KeyID
	signed2, err := tok2.SignedString(sshKP.PrivateKey())
	if err != nil {
		t.Fatalf("sign via Ed25519 directly: %v", err)
	}

	if signed1 != signed2 {
		t.Fatalf("switch off signing output changed:\ngot:  %s\nwant: %s", signed1, signed2)
	}

	// With the switch on, NewPair uses ML-DSA-65 with its own persisted key.
	cfg.JWT.MLDSAEnabled = true
	pqPair, err := NewPair(cfg)
	if err != nil {
		t.Fatalf("NewPair (on): %v", err)
	}
	if pqPair.SigningMethod().Alg() != "ML-DSA-65" {
		t.Fatalf("got alg %q, want ML-DSA-65", pqPair.SigningMethod().Alg())
	}
	if pqPair.JWK().KeyID == pair.JWK().KeyID {
		t.Fatal("ML-DSA key ID must be distinct from Ed25519 key ID")
	}
	if _, err := os.Stat(cfg.JWT.MLDSAKeyPath); err != nil {
		t.Fatalf("expected ML-DSA key file to exist: %v", err)
	}
}
