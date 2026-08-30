package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestParseASPEURI(t *testing.T) {
	got, err := ParseASPEURI("ASPE:Example.ORG:abcdefghijklmnopqrstuvwx23")
	if err != nil {
		t.Fatal(err)
	}
	if got.String() != "aspe:example.org:ABCDEFGHIJKLMNOPQRSTUVWX23" {
		t.Fatalf("unexpected URI: %s", got.String())
	}
	if _, err := ParseASPEURI("aspe:localhost:ABC"); err == nil {
		t.Fatal("invalid ASPE URI should fail")
	}
}

func TestParseAndVerifyASPEProfile(t *testing.T) {
	publicKey, privateKey, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	key := jwk{KTY: "OKP", Crv: "Ed25519", X: base64.RawURLEncoding.EncodeToString(publicKey)}
	fingerprint, err := key.fingerprint()
	if err != nil {
		t.Fatal(err)
	}
	uri, err := ParseASPEURI("aspe:example.org:" + fingerprint)
	if err != nil {
		t.Fatal(err)
	}
	payload, err := json.Marshal(map[string]any{
		"http://ariadne.id/version": 0,
		"http://ariadne.id/type":    "profile",
		"http://ariadne.id/name":    "测试身份",
		"http://ariadne.id/claims":  []string{"dns:example.org?type=TXT"},
	})
	if err != nil {
		t.Fatal(err)
	}
	header, err := json.Marshal(jwsHeader{Typ: "JWT", Alg: "EdDSA", Kid: fingerprint, JWK: key})
	if err != nil {
		t.Fatal(err)
	}
	encodedHeader := base64.RawURLEncoding.EncodeToString(header)
	encodedPayload := base64.RawURLEncoding.EncodeToString(payload)
	signingInput := encodedHeader + "." + encodedPayload
	signature := ed25519.Sign(privateKey, []byte(signingInput))
	rawJWS := []byte(signingInput + "." + base64.RawURLEncoding.EncodeToString(signature))

	profile, err := ParseAndVerifyASPEProfile(rawJWS, uri, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	if profile.Name != "测试身份" || len(profile.Claims) != 1 {
		t.Fatalf("unexpected profile: %+v", profile)
	}

	parts := strings.Split(string(rawJWS), ".")
	parts[1] = base64.RawURLEncoding.EncodeToString([]byte(`{"http://ariadne.id/version":0,"http://ariadne.id/type":"profile","http://ariadne.id/name":"tampered","http://ariadne.id/claims":[]}`))
	if _, err := ParseAndVerifyASPEProfile([]byte(strings.Join(parts, ".")), uri, time.Now()); err == nil {
		t.Fatal("tampered JWS should fail")
	}
}
