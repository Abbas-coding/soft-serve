package jwk

import (
	"crypto/mldsa"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"github.com/golang-jwt/jwt/v5"
)

var (
	// ErrEmptyMLDSAKeyPath is returned when the ML-DSA key path is empty.
	ErrEmptyMLDSAKeyPath = errors.New("empty ML-DSA key path")

	// ErrInvalidMLDSAKey is returned when an ML-DSA key file cannot be parsed.
	ErrInvalidMLDSAKey = errors.New("invalid ML-DSA key")
)

const mldsaPrivateKeyPEMType = "ML-DSA-65 PRIVATE KEY"

// SigningMethodMLDSA implements jwt.SigningMethod for FIPS 204 ML-DSA.
type SigningMethodMLDSA struct {
	name   string
	params mldsa.Parameters
}

// SigningMethodMLDSA65 is the ML-DSA-65 JWT signing method.
var SigningMethodMLDSA65 = &SigningMethodMLDSA{
	name:   "ML-DSA-65",
	params: mldsa.MLDSA65(),
}

func init() {
	jwt.RegisterSigningMethod(SigningMethodMLDSA65.Alg(), func() jwt.SigningMethod {
		return SigningMethodMLDSA65
	})
}

// Alg returns the JOSE algorithm identifier for this signing method.
func (m *SigningMethodMLDSA) Alg() string {
	return m.name
}

// Sign signs signingString with an *mldsa.PrivateKey.
func (m *SigningMethodMLDSA) Sign(signingString string, key any) ([]byte, error) {
	sk, ok := key.(*mldsa.PrivateKey)
	if !ok {
		return nil, jwt.ErrInvalidKeyType
	}
	if sk.PublicKey().Parameters().String() != m.params.String() {
		return nil, jwt.ErrInvalidKey
	}
	return sk.SignDeterministic([]byte(signingString), nil)
}

// Verify verifies sig over signingString with an *mldsa.PublicKey.
func (m *SigningMethodMLDSA) Verify(signingString string, sig []byte, key any) error {
	pk, ok := key.(*mldsa.PublicKey)
	if !ok {
		return jwt.ErrInvalidKeyType
	}
	if pk.Parameters().String() != m.params.String() {
		return jwt.ErrInvalidKey
	}
	if err := mldsa.Verify(pk, []byte(signingString), sig, nil); err != nil {
		return jwt.ErrSignatureInvalid
	}
	return nil
}

// LoadMLDSAKey loads an ML-DSA-65 private key from path.
func LoadMLDSAKey(path string) (*mldsa.PrivateKey, error) {
	if path == "" {
		return nil, ErrEmptyMLDSAKeyPath
	}

	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(data)
	if block == nil || block.Type != mldsaPrivateKeyPEMType || len(block.Bytes) != mldsa.PrivateKeySize {
		return nil, ErrInvalidMLDSAKey
	}

	sk, err := mldsa.NewPrivateKey(mldsa.MLDSA65(), block.Bytes)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalidMLDSAKey, err)
	}

	return sk, nil
}

// LoadOrCreateMLDSAKey loads an ML-DSA-65 private key from path, generating
// and storing a new key with 0600 permissions if the file does not exist.
func LoadOrCreateMLDSAKey(path string) (*mldsa.PrivateKey, error) {
	sk, err := LoadMLDSAKey(path)
	if err == nil || !errors.Is(err, os.ErrNotExist) {
		return sk, err
	}

	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}

	sk, err = mldsa.GenerateKey(mldsa.MLDSA65())
	if err != nil {
		return nil, err
	}

	encoded := pem.EncodeToMemory(&pem.Block{
		Type:  mldsaPrivateKeyPEMType,
		Bytes: sk.Bytes(),
	})

	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if err != nil {
		if errors.Is(err, os.ErrExist) {
			return LoadMLDSAKey(path)
		}
		return nil, err
	}

	if _, err := f.Write(encoded); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return nil, err
	}

	if err := f.Close(); err != nil {
		_ = os.Remove(path)
		return nil, err
	}

	return sk, nil
}
