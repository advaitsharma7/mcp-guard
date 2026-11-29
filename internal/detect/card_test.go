package detect

import "testing"

func TestCreditCard(t *testing.T) {
	r, _ := New(Options{})
	tests := []struct {
		name, in, want string
	}{
		{"visa plain", "card 4111111111111111 on file", "card [REDACTED:credit_card] on file"},
		{"visa spaces", "4111 1111 1111 1111", "[REDACTED:credit_card]"},
		{"mastercard dashes", "5500-0055-5555-5559", "[REDACTED:credit_card]"},
		{"amex 15 digits", "378282246310005", "[REDACTED:credit_card]"},
		{"16 digits failing luhn untouched", "1234567812345678", "1234567812345678"},
		{"visa-like failing luhn untouched", "4111111111111112", "4111111111111112"},
		{"amex grouped 4-6-5", "3782 822463 10005", "[REDACTED:credit_card]"},
		{"card followed by another number", "4111 1111 1111 1111 123", "[REDACTED:credit_card] 123"},
		{"order number untouched", "order 12345", "order 12345"},
		{"20 digit run untouched", "41111111111111111111", "41111111111111111111"},
		{"leading 0 untouched", "0000000000000000", "0000000000000000"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got, _ := r.String(tc.in); got != tc.want {
				t.Errorf("got %q want %q", got, tc.want)
			}
		})
	}
}
