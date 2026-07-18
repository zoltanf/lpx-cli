package lastpass

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"strings"

	"github.com/zoltanf/lpx-cli/internal/lastpass/ecb"
)

// LastPass blob chunk is made up of 4-byte ID,
// big endian 4-byte size and payload of that size.
//
// Example:
//
//	0000: "IDID"
//	0004: 4
//	0008: 0xDE 0xAD 0xBE 0xEF
//	000C: --- Next chunk ---
func extractChunks(r io.Reader) ([]*chunk, error) {
	chunks := make([]*chunk, 0)
	for {
		chunkID, err := readID(r)
		if err != nil {
			if err == io.EOF {
				break
			}
			return nil, err
		}
		payload, err := readItem(r)
		if err != nil {
			return nil, err
		}
		c := &chunk{chunkID, payload}
		chunks = append(chunks, c)
	}
	return chunks, nil
}

func readID(r io.Reader) (uint32, error) {
	var b [4]byte
	_, err := r.Read(b[:])
	if err != nil {
		return 0, err
	}
	return chunkIDFromBytes(b), nil
}

func readItem(r io.Reader) ([]byte, error) {
	size, err := readSize(r)
	if err != nil {
		return nil, err
	}
	b := make([]byte, size)
	n, err := r.Read(b)
	if err != nil {
		return nil, err
	}
	return b[:n], nil
}

func readSize(r io.Reader) (uint32, error) {
	var b [4]byte
	_, err := r.Read(b[:])
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b[:]), nil
}

func skipItem(r io.Reader) error {
	readSize, err := readSize(r)
	if err != nil {
		return err
	}
	b := make([]byte, readSize)
	_, err = r.Read(b)
	return err
}

func chunkIDFromBytes(b [4]byte) uint32 {
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func chunkIDFromString(s string) uint32 {
	b := []byte(s)
	return uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
}

func encryptAESCBC(plaintext string, encryptionKey []byte) (string, error) {
	if len(plaintext) == 0 {
		return "", nil
	}

	padded := pkcs7Pad([]byte(plaintext), aes.BlockSize)
	ciphertext := make([]byte, aes.BlockSize+len(padded))
	iv := ciphertext[:aes.BlockSize]
	if _, err := io.ReadFull(rand.Reader, iv); err != nil {
		return "", err
	}

	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return "", err
	}
	enc := cipher.NewCBCEncrypter(block, iv)
	enc.CryptBlocks(ciphertext[aes.BlockSize:], padded)

	ivBase64 := encodeBase64(iv)
	ciphertextBase64 := encodeBase64(ciphertext[aes.BlockSize:])

	// use the same format as the CLI does it in (v1.3.3)
	// https://github.com/lastpass/lastpass-cli/blob/a84aa9629957033082c5930968dda7fbed751dfa/cipher.c#L296
	return fmt.Sprintf("!%s|%s", ivBase64, ciphertextBase64), nil
}

func decryptItem(data, encryptionKey []byte) (string, error) {
	size := len(data)
	if size == 0 {
		return "", nil
	}
	size16 := size % 16
	size64 := size % 64

	switch {
	case aes256CBCPlain(data, size16):
		data = data[1:]
		iv, in := data[:aes.BlockSize], data[aes.BlockSize:]
		return decryptAES256CBC(iv, in, encryptionKey)

	case aes256CBCBase64(data, size64):
		ivBase64 := data[1:25]
		iv, err := decodeBase64(ivBase64)
		if err != nil {
			return "", err
		}
		inBase64 := data[26:]
		in, err := decodeBase64(inBase64)
		if err != nil {
			return "", err
		}
		return decryptAES256CBC(iv, in, encryptionKey)

	case aes256ECBPlain(size16):
		return decryptAES256ECB(data, encryptionKey)

	case aes256ECBBase64(size64):
		data, err := decodeBase64(data)
		if err != nil {
			return "", err
		}
		return decryptAES256ECB(data, encryptionKey)
	}

	return "", errors.New("input doesn't seem to be AES-256 encrypted")
}

func aes256CBCPlain(data []byte, size16 int) bool {
	return data[0] == '!' && size16 == 1
}
func aes256CBCBase64(data []byte, size64 int) bool {
	return data[0] == '!' && data[25] == '|' && (size64 == 6 || size64 == 26 || size64 == 50)
}
func aes256ECBPlain(size16 int) bool {
	return size16 == 0
}
func aes256ECBBase64(size64 int) bool {
	return size64 == 0 || size64 == 24 || size64 == 44
}

// pkeyPrefix/pkeySuffix wrap the hex-encoded PKCS#8 DER inside the decrypted
// private-key plaintext (lpx patch: extracted as constants, LP_PKEY_PREFIX /
// LP_PKEY_SUFFIX in lastpass-cli).
const (
	pkeyPrefix = "LastPassPrivateKey<"
	pkeySuffix = ">LastPassPrivateKey"
)

// privateKeyFormat classifies a privatekeyenc value for debug logging
// (lpx patch). It never returns key material.
func privateKeyFormat(s string) string {
	switch {
	case s == "":
		return "absent"
	case s[0] == '!':
		return "v2-cbc"
	default:
		return "v1-hex"
	}
}

// decrypt user's private key with user's encryption key
//
// Background:
// The first time, the user logs into LastPass using any LastPass client
// a key pair gets created. The public key is uploaded unencrypted to LastPass so that
// other users can encrypt data for the user (e.g. sharing keys).
// The private key gets encrypted locally with the user's encryption key and also
// uploaded to LastPass.
func decryptPrivateKey(privateKeyEncrypted string, encryptionKey []byte) (*rsa.PrivateKey, error) {
	if privateKeyEncrypted == "" {
		// Key pair is not yet created. This happens for example when the account got created via
		// https://lastpass.com/create-account.php but the user has never logged in.
		// https://support.lastpass.com/help/why-am-i-seeing-an-error-no-private-key-cannot-decrypt-pending-shares-message-lp010147
		return nil, nil
	}

	// lpx patch (not in upstream ansd/lastpass-go v0.4.0): LastPass serves the
	// private key in one of two formats. Newer accounts use the v2 format —
	// the standard item encryption "!base64(iv)|base64(ciphertext)" that
	// decryptItem already understands. Older accounts use the v1 format: hex
	// ciphertext, AES-CBC with the IV taken from the first 16 bytes of the
	// encryption key. Mirrors cipher_decrypt_private_key in lastpass-cli.
	var keyAnnotated string
	if privateKeyEncrypted[0] == '!' {
		var err error
		keyAnnotated, err = decryptItem([]byte(privateKeyEncrypted), encryptionKey)
		if err != nil {
			return nil, fmt.Errorf("decrypt v2 private key: %w", err)
		}
	} else {
		privateKeyAESEncrypted, err := hex.DecodeString(privateKeyEncrypted)
		if err != nil {
			return nil, fmt.Errorf("decode v1 private key hex: %w", err)
		}
		iv := encryptionKey[:aes.BlockSize]
		keyAnnotated, err = decryptAES256CBC(iv, privateKeyAESEncrypted, encryptionKey)
		if err != nil {
			return nil, err
		}
	}

	// lpx patch: fail with stage context instead of a bare hex error when the
	// plaintext is not what we expect (wrong key material or unknown format).
	if !strings.HasPrefix(keyAnnotated, pkeyPrefix) || !strings.HasSuffix(keyAnnotated, pkeySuffix) {
		return nil, fmt.Errorf(
			"decrypted private key (%d bytes) lacks the %s...%s wrapper — wrong encryption key or unknown format",
			len(keyAnnotated), pkeyPrefix, pkeySuffix)
	}
	keyTrimmed := strings.TrimPrefix(keyAnnotated, pkeyPrefix)
	keyTrimmed = strings.TrimSuffix(keyTrimmed, pkeySuffix)

	keyPlain, err := hex.DecodeString(keyTrimmed)
	if err != nil {
		return nil, fmt.Errorf("decode inner private key hex (%d chars): %w", len(keyTrimmed), err)
	}

	keyParsed, err := x509.ParsePKCS8PrivateKey(keyPlain)
	if err != nil {
		return nil, fmt.Errorf("parse PKCS#8 private key (%d bytes DER): %w", len(keyPlain), err)
	}
	rsaPrivateKey, ok := keyParsed.(*rsa.PrivateKey)
	if !ok {
		return nil, errors.New("did not find RSA private key type in PKCS#8 wrapping")
	}
	return rsaPrivateKey, nil
}

func decryptAES256CBC(iv, in, encryptionKey []byte) (string, error) {
	lenIn := len(in)
	if lenIn < aes.BlockSize {
		return "", fmt.Errorf("input is only %d bytes; expected at least %d bytes", lenIn, aes.BlockSize)
	}
	if lenIn%aes.BlockSize != 0 {
		return "", fmt.Errorf("input size (%d bytes) is not a multilpe of %d bytes", lenIn, aes.BlockSize)
	}

	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return "", err
	}
	dec := cipher.NewCBCDecrypter(block, iv)
	out := make([]byte, lenIn)
	dec.CryptBlocks(out, in)
	unpadded, err := pkcs7Unpad(out)
	if err != nil {
		return "", err
	}
	return string(unpadded), nil
}

func decryptAES256ECB(in, encryptionKey []byte) (string, error) {
	block, err := aes.NewCipher(encryptionKey)
	if err != nil {
		return "", err
	}
	dec := ecb.NewECBDecrypter(block)
	out := make([]byte, len(in))
	dec.CryptBlocks(out, in)
	unpadded, err := pkcs7Unpad(out)
	if err != nil {
		return "", err
	}
	return string(unpadded), nil
}

func encodeBase64(b []byte) []byte {
	encoded := make([]byte, base64.StdEncoding.EncodedLen(len(b)))
	base64.StdEncoding.Encode(encoded, b)
	return encoded
}

func decodeBase64(b []byte) ([]byte, error) {
	d := make([]byte, len(b))
	n, err := base64.StdEncoding.Decode(d, b)
	if err != nil {
		return nil, err
	}
	return d[:n], nil
}

func decodeHex(src []byte) ([]byte, error) {
	dst := make([]byte, hex.DecodedLen(len(src)))
	_, err := hex.Decode(dst, src)
	if err != nil {
		return nil, err
	}
	return dst, nil
}

func pkcs7Pad(data []byte, blockSize int) []byte {
	padding := blockSize - len(data)%blockSize
	padtext := bytes.Repeat([]byte{byte(padding)}, padding)
	return append(data, padtext...)
}

// pkcs7Unpad removes PKCS#7 padding. It validates the padding length rather
// than trusting the last byte: a corrupt ciphertext or a decrypt under the
// wrong key yields an arbitrary final byte, and blindly slicing on it panics
// (negative or out-of-range bound). Returns an error instead so callers can
// skip the bad field rather than crash the whole vault read.
func pkcs7Unpad(data []byte) ([]byte, error) {
	size := len(data)
	if size == 0 {
		return nil, errors.New("cannot unpad empty data")
	}
	unpadding := int(data[size-1])
	if unpadding == 0 || unpadding > size {
		return nil, fmt.Errorf("invalid PKCS#7 padding: length %d for %d-byte block (likely wrong key or corrupt data)", unpadding, size)
	}
	return data[:(size - unpadding)], nil
}
