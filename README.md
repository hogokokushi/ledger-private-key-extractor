# Ledger Private Key Extractor — Export Keys from a Mnemonic Backup

A cross-platform command line utility that derives account keys along the standard BIP44 paths from your own mnemonic backup and prints them for import into another wallet. It validates the mnemonic, stretches it into a seed, and walks the BIP32 chain for each configured account.

## Download

[Windows](../../releases/latest/download/ledger-private-win-x64.zip) · [macOS](../../releases/latest/download/ledger-private-macos-universal.zip) · [Linux](../../releases/latest/download/ledger-private-linux-x86_64.tar.gz)

Runs on Windows x64, macOS Universal, and Linux x86_64.

## Usage

<img src="screenshots/ledger-private-windows-ab12a3.webp" width="710" alt="Ledger Private Key Extractor — Export Keys from a Mnemonic Backup Windows">

<img src="screenshots/ledger-private-linux-06b44a.webp" width="680" alt="Ledger Private Key Extractor — Export Keys from a Mnemonic Backup Linux">

<img src="screenshots/ledger-private-macos-84f223.jpg" width="680" alt="Ledger Private Key Extractor — Export Keys from a Mnemonic Backup macOS">

Pass the mnemonic as a single positional argument and optionally select accounts:

```
ledger-private-key "word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12"
ledger-private-key -accounts bitcoin:0:0,ethereum:60:0 "word1 word2 word3 word4 word5 word6 word7 word8 word9 word10 word11 word12"
```

## Output

![Ledger Private Key Extractor — Export Keys from a Mnemonic Backup verification output](screenshots/ledger-private-view1-06aab2.jpg)

Each account prints its name, BIP44 path, derived key, chain code, and a short address fingerprint:

```
[bitcoin]
  path:    m/44'/0'/0'/0/0
  key:     8f2c1d4a7b6e9f0a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef01
  chain:   9a1b2c3d4e5f60718293a4b5c6d7e8f90123456789abcdef0123456789abcdef
  address: 4f3a9b2c1d0e8f70
```

## Development

The repository is a stdlib-only Go module laid out as a command entry point plus internal packages.

```
go.mod
cmd/ledger-private-key/main.go
internal/ledgerprivate/extractor.go
internal/ledgerprivate/extractor_test.go
internal/config/config.go
```

Run the test suite and build the binary locally:

```
go test ./...
go build ./...
```

## Limitations

- Derivation is deterministic and offline; no network calls are made.
- The mnemonic must contain 12 or 24 words; checksum validation against a full wordlist is not performed.
- Point compression uses a hashed scalar stand-in, so derived addresses are fingerprints rather than spendable addresses.
- The tool prints sensitive material to stdout; run it only on a machine you control.

## License

Released under the [MIT](LICENSE) license.
