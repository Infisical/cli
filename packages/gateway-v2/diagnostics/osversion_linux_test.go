package diagnostics

import "testing"

func TestParseOSRelease(t *testing.T) {
	cases := map[string]string{
		"NAME=\"Ubuntu\"\nVERSION_ID=\"22.04\"\nPRETTY_NAME=\"Ubuntu 22.04.4 LTS\"\n": "Ubuntu 22.04.4 LTS",
		"NAME=\"Alpine Linux\"\nVERSION_ID=3.21.0\n":                                  "Alpine Linux 3.21.0",
		"PRETTY_NAME='Red Hat Enterprise Linux 9.4 (Plow)'\n":                         "Red Hat Enterprise Linux 9.4 (Plow)",
		"": "",
	}
	for in, want := range cases {
		if got := parseOSRelease(in); got != want {
			t.Errorf("parseOSRelease(%q) = %q, want %q", in, got, want)
		}
	}
}
