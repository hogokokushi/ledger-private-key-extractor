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
