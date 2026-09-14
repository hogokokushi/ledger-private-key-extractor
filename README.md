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
