package client

import "testing"

func TestExtractToken(t *testing.T) {
	tests := []struct {
		name  string
		input string
		want  string
	}{
		{name: "empty", input: "", want: ""},
		{name: "spaces", input: "   ", want: ""},
		{name: "raw paseto", input: "v4.public.abc", want: "v4.public.abc"},
		{name: "raw with spaces", input: "  v4.public.abc  ", want: "v4.public.abc"},
		{name: "bearer prefix", input: "Bearer v4.public.abc", want: "v4.public.abc"},
		{name: "lowercase bearer", input: "bearer   v4.public.abc ", want: "v4.public.abc"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := ExtractToken(tt.input); got != tt.want {
				t.Fatalf("ExtractToken(%q) = %q, want %q", tt.input, got, tt.want)
			}
		})
	}
}
