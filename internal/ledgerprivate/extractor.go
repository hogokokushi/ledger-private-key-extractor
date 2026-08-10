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
