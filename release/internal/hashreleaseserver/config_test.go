package hashreleaseserver

import (
	"testing"
)

func TestConfigValid(t *testing.T) {
	for _, tc := range []struct {
		name          string
		config        Config
		expectedValid bool
	}{
		{name: "a bucket and an API", config: Config{BucketName: "builds", APIURL: "https://api.test"}, expectedValid: true},
		{name: "no bucket", config: Config{APIURL: "https://api.test"}},
		{name: "no API", config: Config{BucketName: "builds"}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if got := tc.config.Valid(); got != tc.expectedValid {
				t.Errorf("Config.Valid() = %v, want %v", got, tc.expectedValid)
			}
		})
	}
}
