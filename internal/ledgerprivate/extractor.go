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
