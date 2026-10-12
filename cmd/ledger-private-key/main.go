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
		fmt.Fprintln(os.Stderr, "usage: ledger-private-key [flags] <mnemonic>")
		flag.PrintDefaults()
	}
	flag.Parse()

	if flag.NArg() != 1 {
		flag.Usage()
		os.Exit(2)
	}
	mnemonic := flag.Arg(0)

	accounts, err := config.ParseAccounts(*accountsFlag)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	extractor, err := ledgerprivate.New(mnemonic, *passphraseFlag, accounts)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	records, err := extractor.Extract()
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	fmt.Print(ledgerprivate.Render(records))
}
