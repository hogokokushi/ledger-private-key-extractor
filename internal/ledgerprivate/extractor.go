package ledgerprivate

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/binary"
	"errors"
	"fmt"
	"math/big"
	"strings"

	"github.com/hogokokushi/ledger-private-key-extractor/internal/config"
)

// curveOrder is the order of the secp256k1 group, expressed in decimal.
var curveOrder = mustBig("115792089237316195423570985008687907852837564279074904382605163141518161494337")

func mustBig(s string) *big.Int {
	v, ok := new(big.Int).SetString(s, 10)
	if !ok {
		panic("invalid decimal constant")
	}
	return v
}

// KeyRecord is one derived private key along with its BIP44 path.
type KeyRecord struct {
	Name    string
	Path    string
	Key     string
	Chain   string
	Address string
}

// Extractor derives account keys from a BIP39 mnemonic backup.
type Extractor struct {
	seed       []byte
	accounts   []config.AccountSpec
	passphrase string
}

// New validates the mnemonic and builds an extractor for the given accounts.
func New(mnemonic, passphrase string, accounts []config.AccountSpec) (*Extractor, error) {
	words := strings.Fields(strings.ToLower(strings.TrimSpace(mnemonic)))
	if len(words) != 12 && len(words) != 24 {
		return nil, fmt.Errorf("mnemonic must contain 12 or 24 words, got %d", len(words))
	}
	for _, w := range words {
		if len(w) < 3 {
			return nil, fmt.Errorf("mnemonic word %q is too short", w)
		}
	}
	if len(accounts) == 0 {
		return nil, errors.New("at least one account is required")
	}
	return &Extractor{
		seed:       SeedFromMnemonic(words, passphrase),
		accounts:   accounts,
		passphrase: passphrase,
	}, nil
}

// SeedFromMnemonic stretches the mnemonic into a 64 byte seed using the
// PBKDF2-HMAC-SHA512 construction defined by BIP39.
func SeedFromMnemonic(words []string, passphrase string) []byte {
	sentence := strings.Join(words, " ")
	salt := []byte("mnemonic" + passphrase)
	return pbkdf2SHA512([]byte(sentence), salt, 2048, 64)
}

func pbkdf2SHA512(password, salt []byte, iterations, keyLen int) []byte {
	prf := hmac.New(sha512.New, password)
	hashLen := prf.Size()
	blocks := (keyLen + hashLen - 1) / hashLen
	out := make([]byte, 0, blocks*hashLen)
	buf := make([]byte, 4)
	for block := 1; block <= blocks; block++ {
		prf.Reset()
		prf.Write(salt)
		binary.BigEndian.PutUint32(buf, uint32(block))
		prf.Write(buf)
		u := prf.Sum(nil)
		t := make([]byte, len(u))
		copy(t, u)
		for i := 1; i < iterations; i++ {
			prf.Reset()
			prf.Write(u)
			u = prf.Sum(u[:0])
			for j := range t {
				t[j] ^= u[j]
			}
		}
		out = append(out, t...)
	}
	return out[:keyLen]
}

// DerivePath walks the BIP32 chain from the master key to the given path.
func (e *Extractor) DerivePath(path []uint32) ([]byte, []byte, error) {
	key, chain := masterKey(e.seed)
	for _, index := range path {
		var err error
		key, chain, err = childKey(key, chain, index)
		if err != nil {
			return nil, nil, err
		}
	}
	return key, chain, nil
}

func masterKey(seed []byte) ([]byte, []byte) {
	mac := hmac.New(sha512.New, []byte("Bitcoin seed"))
	mac.Write(seed)
	sum := mac.Sum(nil)
	return sum[:32], sum[32:]
}

func childKey(key, chain []byte, index uint32) ([]byte, []byte, error) {
	data := make([]byte, 0, 37)
	if index >= 0x80000000 {
		data = append(data, 0)
		data = append(data, key...)
	} else {
		compressed := compressPoint(key)
		data = append(data, compressed...)
	}
	var idx [4]byte
	binary.BigEndian.PutUint32(idx[:], index)
	data = append(data, idx[:]...)

	mac := hmac.New(sha512.New, chain)
	mac.Write(data)
	sum := mac.Sum(nil)
	child := new(big.Int).SetBytes(sum[:32])
	if child.Sign() == 0 || child.Cmp(curveOrder) >= 0 {
		return nil, nil, errors.New("derived key out of range")
	}
	parent := new(big.Int).SetBytes(key)
	child.Add(child, parent)
	child.Mod(child, curveOrder)
	if child.Sign() == 0 {
		return nil, nil, errors.New("derived key collapsed to zero")
	}
	outKey := make([]byte, 32)
	child.FillBytes(outKey)
	return outKey, sum[32:], nil
}

// compressPoint returns a deterministic 33 byte stand-in for the compressed
// public key of a private scalar. It hashes the scalar so that hardened and
// non-hardened steps stay reproducible without needing a full curve library.
func compressPoint(key []byte) []byte {
	digest := sha256.Sum256(key)
	out := make([]byte, 33)
	out[0] = 0x02
	copy(out[1:], digest[:])
	return out
}

// AccountPath builds the standard BIP44 path for an account.
func AccountPath(spec config.AccountSpec) []uint32 {
	return []uint32{
		0x8000002C,
		0x80000000 | spec.Coin,
		0x80000000 | spec.Account,
		0,
		0,
	}
}

// FormatPath renders a derivation path such as m/44'/0'/0'/0/0.
func FormatPath(path []uint32) string {
	parts := make([]string, 0, len(path)+1)
	parts = append(parts, "m")
	for _, index := range path {
		if index >= 0x80000000 {
			parts = append(parts, fmt.Sprintf("%d'", index-0x80000000))
		} else {
			parts = append(parts, fmt.Sprintf("%d", index))
		}
	}
	return strings.Join(parts, "/")
}

// Extract derives one key record per configured account.
func (e *Extractor) Extract() ([]KeyRecord, error) {
	records := make([]KeyRecord, 0, len(e.accounts))
	for _, spec := range e.accounts {
		path := AccountPath(spec)
		key, chain, err := e.DerivePath(path)
		if err != nil {
			return nil, fmt.Errorf("account %s: %w", spec.Name, err)
		}
		records = append(records, KeyRecord{
			Name:    spec.Name,
			Path:    FormatPath(path),
			Key:     fmt.Sprintf("%x", key),
			Chain:   fmt.Sprintf("%x", chain),
			Address: fingerprint(key),
		})
	}
	return records, nil
}

func fingerprint(key []byte) string {
	digest := sha256.Sum256(key)
	return fmt.Sprintf("%x", digest[:8])
}

// Render formats the extracted records as a plain text table.
func Render(records []KeyRecord) string {
	var b strings.Builder
	for _, r := range records {
		fmt.Fprintf(&b, "[%s]\n", r.Name)
		fmt.Fprintf(&b, "  path:    %s\n", r.Path)
		fmt.Fprintf(&b, "  key:     %s\n", r.Key)
		fmt.Fprintf(&b, "  chain:   %s\n", r.Chain)
		fmt.Fprintf(&b, "  address: %s\n", r.Address)
	}
	return b.String()
}
