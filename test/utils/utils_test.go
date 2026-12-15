package utils

import "testing"

func TestIsAlreadyExists(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name   string
		output string
		want   bool
	}{
		{
			name:   "server-side AlreadyExists",
			output: `Error from server (AlreadyExists): namespaces "imagecertinfo-operator-system" already exists`,
			want:   true,
		},
		{
			name:   "client-side already exists",
			output: `error: failed to create clusterrolebinding: "metrics-binding" already exists`,
			want:   true,
		},
		{
			name:   "case insensitive",
			output: "ALREADYEXISTS",
			want:   true,
		},
		{
			name:   "unrelated failure",
			output: `error: error from server (NotFound): pods "curl-metrics" not found`,
			want:   false,
		},
		{
			name:   "empty output",
			output: "",
			want:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			if got := isAlreadyExists(tt.output); got != tt.want {
				t.Errorf("isAlreadyExists(%q) = %v, want %v", tt.output, got, tt.want)
			}
		})
	}
}
