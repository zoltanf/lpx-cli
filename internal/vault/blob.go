// Minimal reader for the encrypted getaccts.php vault blob, just enough to
// enumerate shared folders (SHAR chunks) with their numeric IDs — which the
// lastpass-go library parses but never exposes (its share struct is private,
// and Accounts() only surfaces the share *name* per account).
//
// Blob layout (see docs/ansd-lastpass-go-notes.md and lastpass-cli blob.c):
// a chunk is [4-byte ASCII id][4-byte BE length][payload]; items inside
// ACCT/SHAR payloads are [4-byte BE length][bytes]. The SHAR item order and
// the key-unwrap logic replicate parseShare in account.go of
// github.com/zoltanf/lpx-cli/internal/lastpass (MIT licensed, Copyright (c) David Ansari),
// and the ciphertext-format detection replicates decryptItem in its
// encoding.go.

package vault

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
)

// ShareInfo is one SHAR chunk of the vault blob: a shared folder the user has
// access to, including blob-only metadata that lastpass-go does not expose.
type ShareInfo struct {
	// ID is the numeric share id (plaintext in the blob), needed for the
	// share.php getinfo call behind `vault shares members`.
	ID string
	// Name includes the "Shared-" prefix. Empty when Pending.
	Name string
	// ReadOnly reports whether the folder is read-only for this user.
	ReadOnly bool
	// Pending marks a share whose AES-wrapped sharing key is absent: the
	// inviter encrypted the sharing key with our RSA public key and no
	// LastPass client has re-wrapped it yet. We deliberately do not
	// replicate the RSA unwrap — opening the folder once in the web vault
	// (or any full client) converts it to the AES case.
	Pending bool
	// Items counts the accounts stored in the folder, excluding the
	// synthetic "http://group" folder-placeholder accounts that
	// lastpass-go also filters out of Accounts().
	Items int
	// key is the unwrapped 32-byte sharing key (nil when Pending). Needed
	// to recognize placeholder accounts whose URL is stored AES-encrypted
	// (post URL-encryption-migration items).
	key []byte
}

// errTruncated is returned when the blob ends mid-chunk or lacks the ENDM/OK
// end marker the server appends to a complete download.
var errTruncated = errors.New("vault blob is truncated")

// ParseShareList walks the raw blob (from client.FetchEncryptedAccounts) and
// returns its shared folders in blob order. encryptionKey is the session's
// master encryption key, used to unwrap each folder's AES-wrapped sharing
// key, which in turn decrypts the folder name (mirrors lastpass-go
// parseShare, AES case only — see ShareInfo.Pending for the RSA case).
func ParseShareList(blob, encryptionKey []byte) ([]ShareInfo, error) {
	r := bytes.NewReader(blob)
	shares := make([]ShareInfo, 0)
	complete := false
	for {
		id, payload, err := readChunk(r)
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, fmt.Errorf("%w: %v", errTruncated, err)
		}
		switch id {
		case "SHAR":
			info, err := parseSharChunk(payload, encryptionKey)
			if err != nil {
				return nil, fmt.Errorf("parse SHAR chunk: %w", err)
			}
			shares = append(shares, info)
		case "ACCT":
			if len(shares) == 0 {
				continue // personal-vault account (they precede all SHAR chunks)
			}
			placeholder, err := isGroupPlaceholder(payload, shares[len(shares)-1].key)
			if err != nil {
				return nil, fmt.Errorf("parse ACCT chunk: %w", err)
			}
			if !placeholder {
				shares[len(shares)-1].Items++
			}
		case "ENDM":
			complete = string(payload) == "OK"
		}
	}
	if !complete {
		return nil, errTruncated
	}
	return shares, nil
}

// readChunk reads one [4-byte id][item] chunk. io.EOF cleanly at the chunk
// boundary means end of blob; any partial read is a truncation error.
func readChunk(r *bytes.Reader) (id string, payload []byte, err error) {
	var idBytes [4]byte
	if _, err := io.ReadFull(r, idBytes[:]); err != nil {
		if errors.Is(err, io.EOF) {
			return "", nil, io.EOF
		}
		return "", nil, fmt.Errorf("read chunk id: %w", err)
	}
	payload, err = readItem(r)
	if err != nil {
		return "", nil, fmt.Errorf("read %s chunk payload: %w", string(idBytes[:]), err)
	}
	return string(idBytes[:]), payload, nil
}

// readItem reads one length-prefixed item: [4-byte BE length][bytes]. The
// declared length is checked against the bytes actually remaining before
// allocating, so a corrupt length prefix cannot trigger a huge allocation.
func readItem(r *bytes.Reader) ([]byte, error) {
	var lenBytes [4]byte
	if _, err := io.ReadFull(r, lenBytes[:]); err != nil {
		return nil, fmt.Errorf("read item length: %w", err)
	}
	size := binary.BigEndian.Uint32(lenBytes[:])
	if uint64(size) > uint64(r.Len()) {
		return nil, fmt.Errorf("item length %d exceeds remaining %d bytes", size, r.Len())
	}
	b := make([]byte, size)
	if _, err := io.ReadFull(r, b); err != nil {
		return nil, fmt.Errorf("read item data: %w", err)
	}
	return b, nil
}

// parseSharChunk decodes one SHAR payload. Item order per lastpass-go
// parseShare: share id (plaintext), RSA-encrypted sharing key (hex, unused
// here), name (encrypted with the sharing key), readonly ("0"/"1"), one
// skipped item, AES-encrypted sharing key (hex of the 32-byte key, encrypted
// with the user's encryption key; empty for pending shares).
func parseSharChunk(payload, encryptionKey []byte) (ShareInfo, error) {
	r := bytes.NewReader(payload)
	shareID, err := readItem(r)
	if err != nil {
		return ShareInfo{}, err
	}
	if _, err := readItem(r); err != nil { // RSA-encrypted sharing key: not unwrapped here
		return ShareInfo{}, err
	}
	nameEncrypted, err := readItem(r)
	if err != nil {
		return ShareInfo{}, err
	}
	readOnlyItem, err := readItem(r)
	if err != nil {
		return ShareInfo{}, err
	}
	if _, err := readItem(r); err != nil { // skipped, mirroring parseShare
		return ShareInfo{}, err
	}
	sharingKeyAESEncrypted, err := readItem(r)
	if err != nil {
		return ShareInfo{}, err
	}

	info := ShareInfo{ID: string(shareID), ReadOnly: string(readOnlyItem) == "1"}

	if len(sharingKeyAESEncrypted) == 0 {
		info.Pending = true
		return info, nil
	}
	keyHex, err := decryptItem(sharingKeyAESEncrypted, encryptionKey)
	if err != nil {
		return ShareInfo{}, fmt.Errorf("share %s: decrypt sharing key: %w", info.ID, err)
	}
	sharingKey, err := hex.DecodeString(keyHex)
	if err != nil {
		return ShareInfo{}, fmt.Errorf("share %s: decode sharing key: %w", info.ID, err)
	}
	if len(sharingKey) != 32 {
		return ShareInfo{}, fmt.Errorf("share %s: sharing key is %d bytes, want 32", info.ID, len(sharingKey))
	}
	name, err := decryptItem(nameEncrypted, sharingKey)
	if err != nil {
		return ShareInfo{}, fmt.Errorf("share %s: decrypt name: %w", info.ID, err)
	}
	info.Name = name
	info.key = sharingKey
	return info, nil
}

// isGroupPlaceholder reports whether an ACCT payload is one of the synthetic
// folder-placeholder accounts LastPass stores with URL "http://group". The
// URL is the fourth item. Items written before the URL-encryption migration
// store it as hex-encoded plaintext (no key needed); migrated items store it
// AES-encrypted with the sharing key. When the URL is encrypted and no key
// is available (pending share), the account is conservatively counted as a
// regular item.
func isGroupPlaceholder(payload, shareKey []byte) (bool, error) {
	r := bytes.NewReader(payload)
	for i := 0; i < 3; i++ { // id, name, group
		if _, err := readItem(r); err != nil {
			return false, err
		}
	}
	urlItem, err := readItem(r)
	if err != nil {
		return false, err
	}
	if len(urlItem) > 0 && urlItem[0] == '!' {
		if shareKey == nil {
			return false, nil
		}
		url, err := decryptItem(urlItem, shareKey)
		if err != nil {
			return false, fmt.Errorf("decrypt account URL: %w", err)
		}
		return url == "http://group", nil
	}
	url, err := hex.DecodeString(string(urlItem))
	if err != nil {
		return false, fmt.Errorf("decode account URL: %w", err)
	}
	return string(url) == "http://group", nil
}

// decryptItem decrypts one AES-256-CBC blob item. Two on-the-wire forms
// occur (detection mirrors lastpass-go decryptItem): raw `!<16-byte
// IV><ciphertext>` and base64 `!<24-char b64 IV>|<b64 ciphertext>`. The
// legacy ECB forms (no `!` sentinel) predate 2014-era vaults and are not
// supported here — lastpass-go would decrypt them, so surface a clear error
// instead of garbage.
func decryptItem(data, key []byte) (string, error) {
	switch {
	case len(data) == 0:
		return "", nil
	case data[0] == '!' && len(data) > 1+aes.BlockSize && (len(data)-1)%aes.BlockSize == 0:
		return decryptAES256CBC(data[1:1+aes.BlockSize], data[1+aes.BlockSize:], key)
	case data[0] == '!' && len(data) > 25 && data[25] == '|':
		iv, err := base64.StdEncoding.DecodeString(string(data[1:25]))
		if err != nil {
			return "", fmt.Errorf("decode IV: %w", err)
		}
		ct, err := base64.StdEncoding.DecodeString(string(data[26:]))
		if err != nil {
			return "", fmt.Errorf("decode ciphertext: %w", err)
		}
		return decryptAES256CBC(iv, ct, key)
	}
	return "", errors.New("unsupported ciphertext format (legacy AES-ECB vault items are not supported)")
}

// decryptAES256CBC decrypts and strips PKCS#7 padding.
func decryptAES256CBC(iv, in, key []byte) (string, error) {
	if len(iv) != aes.BlockSize {
		return "", fmt.Errorf("IV length %d, want %d", len(iv), aes.BlockSize)
	}
	if len(in) == 0 || len(in)%aes.BlockSize != 0 {
		return "", fmt.Errorf("ciphertext length %d is not a positive multiple of %d", len(in), aes.BlockSize)
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	out := make([]byte, len(in))
	cipher.NewCBCDecrypter(block, iv).CryptBlocks(out, in)
	padding := int(out[len(out)-1])
	if padding < 1 || padding > aes.BlockSize || padding > len(out) {
		return "", errors.New("bad PKCS#7 padding (wrong key?)")
	}
	for i := len(out) - padding; i < len(out); i++ {
		if out[i] != byte(padding) {
			return "", errors.New("bad PKCS#7 padding (wrong key?)")
		}
	}
	return string(out[:len(out)-padding]), nil
}
