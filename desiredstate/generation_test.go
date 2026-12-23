package desiredstate

import "testing"

// A change of either of two stores moves the larger of their generations, also when the
// wall clock has stepped back in between.
func TestNextGenerationAcrossStores(t *testing.T) {
	now := NextGeneration(0) + 1_000_000
	containers := nextGeneration(0, now)
	secrets := nextGeneration(0, now-500_000)
	if secrets <= containers {
		t.Fatalf("a change after generation %d got %d", containers, secrets)
	}
	if again := nextGeneration(containers, now-500_000); again <= secrets {
		t.Fatalf("a change after generation %d got %d", secrets, again)
	}
}
