package main

import "testing"

func TestParseTarget(t *testing.T) {
	tests := []struct {
		in, addr, sni string
		wantErr       bool
	}{
		{"https://bschaatsbergen.com", "bschaatsbergen.com:443", "bschaatsbergen.com", false},
		{"https://example.com:8443/path?q=1", "example.com:8443", "example.com", false},
		{"example.com", "example.com:443", "example.com", false},
		{"example.com/some/path", "example.com:443", "example.com", false},
		{"example.com:8443", "example.com:8443", "example.com", false},
		{"1.1.1.1", "1.1.1.1:443", "", false},
		{"[2606:4700::1111]:853", "[2606:4700::1111]:853", "", false},
		{"2606:4700::1111", "[2606:4700::1111]:443", "", false},
		{"ldaps://ldap.example.com", "ldap.example.com:636", "ldap.example.com", false},
		{"", "", "", true},
		{"https://", "", "", true},
	}
	for _, tt := range tests {
		addr, sni, err := parseTarget(tt.in)
		if (err != nil) != tt.wantErr {
			t.Errorf("parseTarget(%q) err = %v, wantErr %v", tt.in, err, tt.wantErr)
			continue
		}
		if addr != tt.addr || sni != tt.sni {
			t.Errorf("parseTarget(%q) = %q, %q; want %q, %q", tt.in, addr, sni, tt.addr, tt.sni)
		}
	}
}
