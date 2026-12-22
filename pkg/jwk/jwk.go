package jwk

import (
	"crypto"
	"crypto/sha256"
	"fmt"

	"github.com/charmbracelet/soft-serve/pkg/config"
	"github.com/go-jose/go-jose/v3"
	"github.com/golang-jwt/jwt/v5"
)

// SigningMethod is a JSON Web Token signing method. It uses Ed25519 keys to
// sign and verify tokens.
var SigningMethod = &jwt.SigningMethodEd25519{}

// Pair is a JSON Web Key pair.
type Pair struct {
	privateKey    crypto.PrivateKey
	jwk           jose.JSONWebKey
	signingMethod jwt.SigningMethod
}

// PrivateKey returns the private key.
func (p Pair) PrivateKey() crypto.PrivateKey {
	return p.privateKey
}

// JWK returns the JSON Web Key.
func (p Pair) JWK() jose.JSONWebKey {
	return p.jwk
}

// SigningMethod returns the JWT signing method for this key pair.
func (p Pair) SigningMethod() jwt.SigningMethod {
	if p.signingMethod == nil {
		return SigningMethod
	}
	return p.signingMethod
}

// NewPair creates a new JSON Web Key pair.
func NewPair(cfg *config.Config) (Pair, error) {
	if cfg == nil {
		return Pair{}, config.ErrNilConfig
	}

	if cfg.JWT.MLDSAEnabled {
		sk, err := LoadOrCreateMLDSAKey(cfg.JWT.MLDSAKeyPath)
		if err != nil {
			return Pair{}, err
		}

		sum := sha256.Sum256(sk.Bytes())
		kid := fmt.Sprintf("%x", sum)
		key := jose.JSONWebKey{
			Key:       sk.PublicKey(),
			KeyID:     kid,
			Algorithm: SigningMethodMLDSA65.Alg(),
		}

		return Pair{
			privateKey:    sk,
			jwk:           key,
			signingMethod: SigningMethodMLDSA65,
		}, nil
	}

	kp, err := config.KeyPair(cfg)
	if err != nil {
		return Pair{}, err
	}

	sum := sha256.Sum256(kp.RawPrivateKey())
	kid := fmt.Sprintf("%x", sum)
	jwk := jose.JSONWebKey{
		Key:       kp.CryptoPublicKey(),
		KeyID:     kid,
		Algorithm: SigningMethod.Alg(),
	}

	return Pair{privateKey: kp.PrivateKey(), jwk: jwk, signingMethod: SigningMethod}, nil
}
