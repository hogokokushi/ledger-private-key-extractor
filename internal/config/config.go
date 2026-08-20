package config

import (
	"errors"
	"fmt"
	"strings"
)

// AccountSpec describes one BIP44 account to derive.
type AccountSpec struct {
	Name    string
	Coin    uint32
	Account uint32
}

// Config holds the derivation settings for an extraction run.
type Config struct {
	Mnemonic   string
	Passphrase string
	Accounts   []AccountSpec
}

// DefaultAccounts returns the standard BIP44 account list used when the
// caller does not supply a custom set.
func DefaultAccounts() []AccountSpec {
	return []AccountSpec{
		{Name: "bitcoin", Coin: 0, Account: 0},
