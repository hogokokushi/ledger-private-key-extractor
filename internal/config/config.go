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
		{Name: "litecoin", Coin: 2, Account: 0},
		{Name: "ethereum", Coin: 60, Account: 0},
	}
}

// ParseAccounts turns a comma separated list of name:coin:account triples
// into AccountSpec values. An empty list yields the default accounts.
func ParseAccounts(raw string) ([]AccountSpec, error) {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return DefaultAccounts(), nil
	}
	var out []AccountSpec
	for _, part := range strings.Split(raw, ",") {
		part = strings.TrimSpace(part)
		if part == "" {
			continue
		}
		fields := strings.Split(part, ":")
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid account spec %q: want name:coin:account", part)
		}
		var coin, account uint32
		if _, err := fmt.Sscanf(fields[1], "%d", &coin); err != nil {
			return nil, fmt.Errorf("invalid coin in %q: %w", part, err)
		}
		if _, err := fmt.Sscanf(fields[2], "%d", &account); err != nil {
			return nil, fmt.Errorf("invalid account in %q: %w", part, err)
		}
		out = append(out, AccountSpec{Name: fields[0], Coin: coin, Account: account})
	}
	if len(out) == 0 {
		return nil, errors.New("no account specs provided")
	}
	return out, nil
}
