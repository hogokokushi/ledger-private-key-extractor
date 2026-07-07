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
