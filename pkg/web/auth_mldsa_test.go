package web

import (
	"crypto/mldsa"
	"encoding/base64"
	"errors"
	"fmt"
	"net/http"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/charmbracelet/soft-serve/pkg/access"
	"github.com/charmbracelet/soft-serve/pkg/config"
	"github.com/charmbracelet/soft-serve/pkg/jwk"
	"github.com/charmbracelet/soft-serve/pkg/proto"
	"github.com/golang-jwt/jwt/v5"
	"github.com/matryer/is"
)

func TestParseJWTDualAlgorithm(t *testing.T) {
	is := is.New(t)
	f := newOracleFixture(t)
	cfg := config.FromContext(f.ctx)
	cfg.JWT.MLDSAKeyPath = filepath.Join(t.TempDir(), "jwt_mldsa65")

	ownerCtx := proto.WithUserContext(f.ctx, f.owner)
	is.NoErr(f.be.AddCollaborator(ownerCtx, "secret", "stranger", access.ReadOnlyAccess))

	stranger, err := f.be.User(f.ctx, "stranger")
	is.NoErr(err)

	now := time.Now().Truncate(time.Second)
	claims := jwt.RegisteredClaims{
		Subject:   fmt.Sprintf("%s#%d", stranger.Username(), stranger.ID()),
		ExpiresAt: jwt.NewNumericDate(now.Add(time.Hour)),
		NotBefore: jwt.NewNumericDate(now),
		IssuedAt:  jwt.NewNumericDate(now),
		Issuer:    cfg.HTTP.PublicURL,
		Audience:  jwt.ClaimStrings{"secret"},
	}

	// Default switch is off: signing path remains EdDSA and byte-for-byte unchanged.
	is.Equal(cfg.JWT.MLDSAEnabled, false)
	edPair, err := jwk.NewPair(cfg)
	is.NoErr(err)
	is.Equal(edPair.SigningMethod().Alg(), jwk.SigningMethod.Alg())

	edTok := jwt.NewWithClaims(edPair.SigningMethod(), claims)
	edTok.Header["kid"] = edPair.JWK().KeyID
	edSigned, err := edTok.SignedString(edPair.PrivateKey())
	is.NoErr(err)

	legacyTok := jwt.NewWithClaims(jwk.SigningMethod, claims)
	legacyTok.Header["kid"] = edPair.JWK().KeyID
	legacySigned, err := legacyTok.SignedString(edPair.PrivateKey())
	is.NoErr(err)
	is.Equal(edSigned, legacySigned)

	// Existing EdDSA token verifies.
	gotClaims, err := parseJWT(f.ctx, edSigned, "secret")
	is.NoErr(err)
	is.Equal(gotClaims.Subject, claims.Subject)

	// Enable ML-DSA signing and mint an ML-DSA-65 token.
	cfg.JWT.MLDSAEnabled = true
	pqPair, err := jwk.NewPair(cfg)
	is.NoErr(err)
	is.Equal(pqPair.SigningMethod().Alg(), "ML-DSA-65")

	pqTok := jwt.NewWithClaims(pqPair.SigningMethod(), claims)
	pqTok.Header["kid"] = pqPair.JWK().KeyID
	pqSigned, err := pqTok.SignedString(pqPair.PrivateKey())
	is.NoErr(err)

	// ML-DSA-65 token verifies.
	gotPQClaims, err := parseJWT(f.ctx, pqSigned, "secret")
	is.NoErr(err)
	is.Equal(gotPQClaims.Subject, claims.Subject)

	// Existing EdDSA token still verifies while ML-DSA signing is enabled.
	gotLegacyClaims, err := parseJWT(f.ctx, edSigned, "secret")
	is.NoErr(err)
	is.Equal(gotLegacyClaims.Subject, claims.Subject)

	// Both algorithms work end-to-end through the HTTP router.
	const path = "/secret.git/info/refs?service=git-upload-pack"
	is.Equal(f.do(http.MethodGet, path, "Bearer "+edSigned).Code, http.StatusOK)
	is.Equal(f.do(http.MethodGet, path, "Bearer "+pqSigned).Code, http.StatusOK)

	// Tampered ML-DSA-65 signature fails.
	parts := strings.Split(pqSigned, ".")
	is.Equal(len(parts), 3)
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	is.NoErr(err)
	sigBytes[0] ^= 0xff
	tampered := parts[0] + "." + parts[1] + "." + base64.RawURLEncoding.EncodeToString(sigBytes)
	_, err = parseJWT(f.ctx, tampered, "secret")
	is.True(errors.Is(err, ErrInvalidToken))

	// ML-DSA-65 token signed with a different key fails.
	otherSK, err := mldsa.GenerateKey(mldsa.MLDSA65())
	is.NoErr(err)
	wrongKeyTok := jwt.NewWithClaims(jwk.SigningMethodMLDSA65, claims)
	wrongKeySigned, err := wrongKeyTok.SignedString(otherSK)
	is.NoErr(err)
	_, err = parseJWT(f.ctx, wrongKeySigned, "secret")
	is.True(errors.Is(err, ErrInvalidToken))

	// Unsupported algorithms fail.
	hsTok := jwt.NewWithClaims(jwt.SigningMethodHS256, claims)
	hsSigned, err := hsTok.SignedString([]byte("secret"))
	is.NoErr(err)
	_, err = parseJWT(f.ctx, hsSigned, "secret")
	is.True(errors.Is(err, ErrInvalidToken))

	noneTok := jwt.NewWithClaims(jwt.SigningMethodNone, claims)
	noneSigned, err := noneTok.SignedString(jwt.UnsafeAllowNoneSignatureType)
	is.NoErr(err)
	_, err = parseJWT(f.ctx, noneSigned, "secret")
	is.True(errors.Is(err, ErrInvalidToken))

	// Cross-algorithm header mismatch fails.
	parts[0] = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"EdDSA","typ":"JWT"}`))
	_, err = parseJWT(f.ctx, strings.Join(parts, "."), "secret")
	is.True(errors.Is(err, ErrInvalidToken))

	// Existing claim checks still apply to ML-DSA-65 tokens.
	_, err = parseJWT(f.ctx, pqSigned, "other-repo")
	is.True(errors.Is(err, ErrInvalidToken))
}
