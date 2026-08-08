package main

import (
	"flag"
	"fmt"
	"os"

	"github.com/hogokokushi/ledger-private-key-extractor/internal/config"
	"github.com/hogokokushi/ledger-private-key-extractor/internal/ledgerprivate"
)

func main() {
	accountsFlag := flag.String("accounts", "", "comma separated name:coin:account triples")
	passphraseFlag := flag.String("passphrase", "", "optional BIP39 passphrase")
	flag.Usage = func() {
