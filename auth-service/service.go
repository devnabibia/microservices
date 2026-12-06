package main

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"strings"
	"time"
)

type Config struct {
	Username string
	Password string
	Secret   string
}

type tokenClaims struct {
	Subject   string `json:"sub"`
	IssuedAt  int64  `json:"iat"`
	ExpiresAt int64  `json:"exp"`
}

func AuthenticateUser(username, password string, cfg Config) bool {
	userOK := hmac.Equal([]byte(username), []byte(cfg.Username))
	passwordOK := hmac.Equal([]byte(password), []byte(cfg.Password))
	return userOK && passwordOK
}

func CreateToken(username, secret string, expiresAt time.Time) (string, time.Time, error) {
	header, err := encodeSegment(map[string]string{"alg": "HS256", "typ": "JWT"})
	if err != nil {
		return "", time.Time{}, err
	}
	now := time.Now().Unix()
	claims, err := encodeSegment(tokenClaims{Subject: username, IssuedAt: now, ExpiresAt: expiresAt.Unix()})
	if err != nil {
		return "", time.Time{}, err
	}
	unsigned := header + "." + claims
	signature := sign(unsigned, secret)
	return unsigned + "." + signature, expiresAt, nil
}

func VerifyToken(token, secret string, now time.Time) (string, error) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 || len(secret) < 32 {
		return "", errors.New("malformed token")
	}
	unsigned := parts[0] + "." + parts[1]
	if !hmac.Equal([]byte(sign(unsigned, secret)), []byte(parts[2])) {
		return "", errors.New("invalid signature")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return "", err
	}
	var header map[string]string
	if err := json.Unmarshal(headerBytes, &header); err != nil || header["alg"] != "HS256" || header["typ"] != "JWT" {
		return "", errors.New("unsupported token header")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	var claims tokenClaims
	if err := json.Unmarshal(payload, &claims); err != nil {
		return "", err
	}
	if claims.Subject == "" || claims.ExpiresAt <= now.Unix() || claims.IssuedAt > now.Add(time.Minute).Unix() {
		return "", errors.New("expired or invalid claims")
	}
	if _, err := strconv.ParseInt(strconv.FormatInt(claims.ExpiresAt, 10), 10, 64); err != nil {
		return "", err
	}
	return claims.Subject, nil
}

func encodeSegment(value interface{}) (string, error) {
	data, err := json.Marshal(value)
	if err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(data), nil
}

func sign(value, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	_, _ = mac.Write([]byte(value))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}
