package ldif

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestGroupMemberDNs(t *testing.T) {
	for _, tc := range []struct {
		name     string
		evidence map[string][]string
		want     []string
		wantErr  bool
	}{
		{
			name: "complete with placeholder and out-of-order ranges",
			evidence: map[string][]string{
				"member": {""}, "member;range=2-*": {"c"}, "member;range=0-1": {"a", "b"},
			},
			want: []string{"a", "b", "c"},
		},
		{name: "ordinary list", evidence: map[string][]string{"member": {"a", "b"}}, want: []string{"a", "b"}},
		{name: "explicitly empty", evidence: map[string][]string{"member": {""}}},
		{name: "no evidence", wantErr: true},
		{name: "missing terminal", evidence: map[string][]string{"member;range=0-1": {"a", "b"}}, wantErr: true},
		{name: "gap", evidence: map[string][]string{"member;range=0-0": {"a"}, "member;range=2-*": {"c"}}, wantErr: true},
		{name: "overlap", evidence: map[string][]string{"member;range=0-1": {"a", "b"}, "member;range=1-*": {"b"}}, wantErr: true},
		{name: "truncated page", evidence: map[string][]string{"member;range=0-1": {"a"}, "member;range=2-*": {"c"}}, wantErr: true},
		{name: "mixed evidence", evidence: map[string][]string{"member": {"a"}, "member;range=0-*": {"a"}}, wantErr: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, err := GroupMemberDNs(tc.evidence)
			if (err != nil) != tc.wantErr || !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("GroupMemberDNs returned %v, %v; want %v, error=%t", got, err, tc.want, tc.wantErr)
			}
		})
	}
}

func TestReadFileDecodesIdentityAndRejectsMalformed(t *testing.T) {
	groupDN := "CN=Review,DC=example"
	memberDN := "CN=Alice,DC=example"
	enc := func(s string) string { return base64.StdEncoding.EncodeToString([]byte(s)) }
	good := "version: 1\n\ndn:: " + enc(groupDN) + "\nobjectClass: group\nobjectSid: S-1-5-21-42-2200\nmember:: " + enc(memberDN) +
		"\n\ndn:: " + enc(memberDN) + "\nobjectSid: S-1-5-21-42-1100\nsIDHistory: S-1-5-21-99-512\nprimaryGroupID: 516\nmemberOf:: " + enc(groupDN) + "\n"

	file := filepath.Join(t.TempDir(), "snapshot.ldif")
	if err := os.WriteFile(file, []byte(good), 0600); err != nil {
		t.Fatal(err)
	}
	entries, err := ReadFile(file)
	if err != nil {
		t.Fatalf("ReadFile error: %v", err)
	}
	if len(entries) != 2 || entries[1].PrimaryGroupID != 516 || len(entries[1].SIDHistory) != 1 {
		t.Fatalf("unexpected entries: %+v", entries)
	}
	for _, src := range []string{"member", "memberof"} {
		_, members, err := ResolveGroupMembers(entries, "S-1-5-21-42-2200", src)
		if err != nil || len(members) != 1 || members["S-1-5-21-42-1100"].Name != memberDN {
			t.Fatalf("%s: members=%+v err=%v", src, members, err)
		}
	}

	bad := strings.Replace(good, "objectSid: S-1-5-21-42-1100", "objectSid:: !!!", 1)
	if err := os.WriteFile(file, []byte(bad), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := ReadFile(file); err == nil || !strings.Contains(err.Error(), "invalid base64") {
		t.Fatalf("expected base64 rejection, got %v", err)
	}
}
