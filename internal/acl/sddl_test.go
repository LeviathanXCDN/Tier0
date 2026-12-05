package acl

import (
	"encoding/binary"
	"testing"
)

func buildTestSID(subAuths ...uint32) []byte {
	buf := make([]byte, 8+len(subAuths)*4)
	buf[0] = 1
	buf[1] = byte(len(subAuths))
	buf[7] = 5
	for i, sa := range subAuths {
		binary.LittleEndian.PutUint32(buf[8+i*4:12+i*4], sa)
	}
	return buf
}

func buildTestStandardACE(aceType, aceFlags uint8, mask uint32, sid []byte) []byte {
	aceSize := uint16(4 + 4 + len(sid))
	buf := make([]byte, aceSize)
	buf[0] = aceType
	buf[1] = aceFlags
	binary.LittleEndian.PutUint16(buf[2:4], aceSize)
	binary.LittleEndian.PutUint32(buf[4:8], mask)
	copy(buf[8:], sid)
	return buf
}

func buildTestObjectACE(aceFlags uint8, mask uint32, guidBytes [16]byte, sid []byte) []byte {
	aceSize := uint16(4 + 4 + 4 + 16 + len(sid))
	buf := make([]byte, aceSize)
	buf[0] = ACETypeAccessAllowedObject
	buf[1] = aceFlags
	binary.LittleEndian.PutUint16(buf[2:4], aceSize)
	binary.LittleEndian.PutUint32(buf[4:8], mask)
	binary.LittleEndian.PutUint32(buf[8:12], ACEObjectTypePresent)
	copy(buf[12:28], guidBytes[:])
	copy(buf[28:], sid)
	return buf
}

func wrapSecurityDescriptorWithOwner(ownerSID []byte, aces ...[]byte) []byte {
	var totalACELen int
	for _, a := range aces {
		totalACELen += len(a)
	}
	aclSize := uint16(8 + totalACELen)
	daclOffset := 20
	ownerOffset := 0
	totalSize := 20 + int(aclSize)
	if len(ownerSID) > 0 {
		ownerOffset = totalSize
		totalSize += len(ownerSID)
	}
	sd := make([]byte, totalSize)
	sd[0] = 1
	binary.LittleEndian.PutUint16(sd[2:4], SDControlSelfRelative|SDControlDACLPresent)
	if ownerOffset > 0 {
		binary.LittleEndian.PutUint32(sd[4:8], uint32(ownerOffset))
		copy(sd[ownerOffset:], ownerSID)
	}
	binary.LittleEndian.PutUint32(sd[16:20], uint32(daclOffset))
	sd[20] = 4 // ACL_REVISION_DS
	binary.LittleEndian.PutUint16(sd[22:24], aclSize)
	binary.LittleEndian.PutUint16(sd[24:26], uint16(len(aces)))

	cursor := 28
	for _, a := range aces {
		copy(sd[cursor:], a)
		cursor += len(a)
	}
	return sd
}

func TestParseSecurityDescriptorInspect(t *testing.T) {
	trusteeSID := buildTestSID(21, 397955417, 626881126, 188441444, 1104)
	ownerSID := buildTestSID(21, 397955417, 626881126, 188441444, 1200)

	dcSyncAllGUID := [16]byte{0xad, 0xf6, 0x31, 0x11, 0x07, 0x9c, 0xd1, 0x11, 0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2}
	keyCredGUID := [16]byte{0x0f, 0xd6, 0x47, 0x5b, 0x90, 0x60, 0xb2, 0x40, 0x9f, 0x37, 0x2a, 0x4d, 0xe8, 0x8f, 0x30, 0x63}

	aceAllow1 := buildTestObjectACE(0, AccessDSControlAccess, dcSyncAllGUID, trusteeSID)
	aceAllow2 := buildTestObjectACE(ACEFlagInherited, AccessDSWriteProp, keyCredGUID, trusteeSID)
	// Inherit-only ACE must be ignored on the target object itself.
	aceInheritOnly := buildTestStandardACE(ACETypeAccessAllowed, ACEFlagInheritOnly, AccessGenericAll, trusteeSID)
	// Explicit deny ACE must flag the principal in DenyPrincipals.
	aceDeny := buildTestStandardACE(ACETypeAccessDenied, 0, AccessWriteDAC, trusteeSID)

	rawSD := wrapSecurityDescriptorWithOwner(ownerSID, aceAllow1, aceAllow2, aceInheritOnly, aceDeny)
	summary, err := ParseSecurityDescriptorInspect(rawSD)
	if err != nil {
		t.Fatalf("unexpected parse error: %v", err)
	}

	wantTrustee := "S-1-5-21-397955417-626881126-188441444-1104"
	wantOwner := "S-1-5-21-397955417-626881126-188441444-1200"
	if summary.OwnerSID != wantOwner {
		t.Fatalf("owner SID = %q, want %q", summary.OwnerSID, wantOwner)
	}
	if len(summary.AllowACEs) != 2 {
		t.Fatalf("expected 2 non-inherit-only allow ACEs, got %d: %+v", len(summary.AllowACEs), summary.AllowACEs)
	}
	if summary.AllowACEs[0].PrincipalSID != wantTrustee || summary.AllowACEs[0].Right != "DSReplicationGetChangesAll" {
		t.Errorf("ACE 0 mismatch: %+v", summary.AllowACEs[0])
	}
	if summary.AllowACEs[1].PrincipalSID != wantTrustee || summary.AllowACEs[1].Right != "WriteKeyCredentialLink" || !summary.AllowACEs[1].Inherited {
		t.Errorf("ACE 1 mismatch: %+v", summary.AllowACEs[1])
	}
	if !summary.DenyPrincipals[wantTrustee] {
		t.Errorf("expected trustee %s in DenyPrincipals", wantTrustee)
	}
}

func TestParseSecurityDescriptor_RejectsTruncated(t *testing.T) {
	cases := [][]byte{
		nil,
		{0x01, 0x00, 0x04},
		{0x02, 0x00, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0}, // wrong SD revision
		{0x01, 0x00, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0}, // truncated DACL
	}
	for i, raw := range cases {
		if _, err := ParseSecurityDescriptor(raw); err == nil {
			t.Fatalf("case %d: expected error for malformed descriptor, got nil", i)
		}
	}
}

func FuzzParseSecurityDescriptor(f *testing.F) {
	sid := buildTestSID(21, 100, 200, 300, 1001)
	guid := [16]byte{0xad, 0xf6, 0x31, 0x11, 0x07, 0x9c, 0xd1, 0x11, 0xf7, 0x9f, 0x00, 0xc0, 0x4f, 0xc2, 0xdc, 0xd2}
	f.Add(wrapSecurityDescriptorWithOwner(sid, buildTestObjectACE(0, AccessDSControlAccess, guid, sid)))
	f.Add([]byte{0x01, 0x00, 0x04, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 20, 0, 0, 0})

	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = ParseSecurityDescriptorInspect(data)
	})
}
