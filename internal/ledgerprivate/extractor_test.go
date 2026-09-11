package ledgerprivate

import (
	"strings"
	"testing"

	"github.com/hogokokushi/ledger-private-key-extractor/internal/config"
)

const sampleMnemonic = "abandon ability able about above absent absorb abstract absurd abuse access accident"

func TestSeedFromMnemonicIsDeterministic(t *testing.T) {
	words := strings.Fields(sampleMnemonic)
	first := SeedFromMnemonic(words, "")
	second := SeedFromMnemonic(words, "")
	if len(first) != 64 {
		t.Fatalf("expected 64 byte seed, got %d", len(first))
	}
	if string(first) != string(second) {
		t.Fatal("seed derivation is not deterministic")
	}
	withPass := SeedFromMnemonic(words, "trezor")
	if string(withPass) == string(first) {
		t.Fatal("passphrase should change the derived seed")
	}
}

func TestExtractStandardAccounts(t *testing.T) {
	ex, err := New(sampleMnemonic, "", config.DefaultAccounts())
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	records, err := ex.Extract()
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(records) != 3 {
		t.Fatalf("expected 3 records, got %d", len(records))
	}
	if records[0].Path != "m/44'/0'/0'/0/0" {
		t.Errorf("unexpected bitcoin path %q", records[0].Path)
	}
	if records[2].Path != "m/44'/60'/0'/0/0" {
		t.Errorf("unexpected ethereum path %q", records[2].Path)
	}
	if len(records[0].Key) != 64 {
		t.Errorf("expected 64 hex chars for key, got %d", len(records[0].Key))
	}
	if strings.Contains(Render(records), "[ethereum]") == false {
		t.Error("rendered output missing ethereum section")
	}
}

func TestNewRejectsShortMnemonic(t *testing.T) {
	if _, err := New("abandon ability able", "", config.DefaultAccounts()); err == nil {
		t.Fatal("expected error for short mnemonic")
	}
}
