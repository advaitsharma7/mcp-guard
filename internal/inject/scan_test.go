package inject

import (
	"slices"
	"testing"
)

func TestScanHiddenCharacterSignals(t *testing.T) {
	tests := []struct {
		name    string
		in      string
		signals []string
		score   int
	}{
		{"clean", "A normal paragraph about quarterly sales.", nil, 0},
		{"zero width", "he​llo", []string{"zero_width_characters"}, 2},
		{"bidi", "abc‮def", []string{"bidi_override_characters"}, 3},
		{"tags", "hi" + tagged("x"), []string{"unicode_tag_characters"}, 5},
		{"zwj emoji is not a signal", "👩‍💻 shipped it", nil, 0},
		{"zero width plus bidi", "a​‮b", []string{"zero_width_characters", "bidi_override_characters"}, 5},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			res := Scan(tc.in)
			if !slices.Equal(res.Signals, tc.signals) || res.Score != tc.score {
				t.Errorf("got %v score %d; want %v score %d", res.Signals, res.Score, tc.signals, tc.score)
			}
		})
	}
}

func TestScanRepeatedCharactersCountOnce(t *testing.T) {
	if res := Scan("a​​​​b"); res.Score != weightZeroWidth {
		t.Errorf("score = %d, want %d", res.Score, weightZeroWidth)
	}
}
