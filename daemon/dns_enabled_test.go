package main

import "testing"

func TestDNSEnabledInProfile(t *testing.T) {
	cases := map[string]bool{
		"mode: rule\ndns:\n  enable: true\n  listen: 127.0.0.1:1053\n": true,
		"mode: rule\ndns:\n  enable: false\n  listen: x\n":             false,
		"mode: rule\n": true,
		"dns:\n  ipv6: true\nproxies:\n  - enable: false\n": true,
	}
	for in, want := range cases {
		if got := dnsEnabledInProfile([]byte(in)); got != want {
			t.Errorf("%q: got %v want %v", in, got, want)
		}
	}
}
