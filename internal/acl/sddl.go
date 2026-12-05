package acl

import (
	"encoding/binary"
	"errors"
	"fmt"
	"strconv"
	"strings"
)

var (
	ErrTruncatedDescriptor = errors.New("security descriptor truncated or malformed")
	ErrTruncatedACL        = errors.New("dacl truncated or malformed")
	ErrInvalidSID          = errors.New("invalid binary or string SID")
)

// Access mask constants (MS-ADTS 5.1.3.2 / MS-DTYP 2.4.3).
const (
	AccessCreateChild     uint32 = 0x00000001
	AccessSelf            uint32 = 0x00000008
	AccessDSWriteProp     uint32 = 0x00000020
	AccessDSControlAccess uint32 = 0x00000100
	AccessWriteDAC        uint32 = 0x00040000
	AccessWriteOwner      uint32 = 0x00080000
	AccessGenericWrite    uint32 = 0x40000000
	AccessGenericAll      uint32 = 0x10000000
)

// ACE type constants (MS-DTYP 2.4.4.1).
const (
	ACETypeAccessAllowed       uint8 = 0x00
	ACETypeAccessDenied        uint8 = 0x01
	ACETypeAccessAllowedObject uint8 = 0x05
	ACETypeAccessDeniedObject  uint8 = 0x06
)

// ACE flag constants (MS-DTYP 2.4.4.1).
const (
	ACEFlagInheritOnly uint8 = 0x08
	ACEFlagInherited   uint8 = 0x10
)

// Object ACE flags (MS-DTYP 2.4.4.3).
const (
	ACEObjectTypePresent          uint32 = 0x00000001
	ACEInheritedObjectTypePresent uint32 = 0x00000002
)

// Security descriptor control flags (MS-DTYP 2.4.6).
const (
	SDControlOwnerDefaulted uint16 = 0x0001
	SDControlDACLPresent    uint16 = 0x0004
	SDControlSelfRelative   uint16 = 0x8000
)

// Active Directory schema & extended right GUIDs (lowercase canonical form).
const (
	GUIDAllZero                    = "00000000-0000-0000-0000-000000000000"
	GUIDUserForceChangePassword    = "00299570-246d-11d0-a768-00aa006e0529"
	GUIDDSReplicationGetChanges    = "1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDDSReplicationGetChangesAll = "1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"
	GUIDDSReplicationFilteredSet   = "89e95b76-444d-4c62-991a-0facbeda640c"
	GUIDMemberAttribute            = "bf9679c0-0de6-11d0-a285-00aa003049e2"
	GUIDKeyCredentialLink          = "5b47d60f-6090-40b2-9f37-2a4de88f3063"
	GUIDAllowedToActOnBehalf       = "3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"
	GUIDGPLink                     = "f30e3bc1-9ff0-11d1-b603-0000f80367c1"
	GUIDServicePrincipalName       = "f3a64788-5306-11d1-a9c5-0000f80367c1"
	GUIDCertificateEnrollment      = "0e10c968-78fb-11d2-90d4-00c04f79dc55"
	GUIDCertificateAutoEnrollment  = "a05b8cc2-17bc-4802-a710-e7c15ab866a2"
)

// ParsedACE represents a security-relevant permission extracted from a DACL.
type ParsedACE struct {
	PrincipalSID string `json:"principal_sid"`
	Right        string `json:"right"`
	ACEType      string `json:"ace_type"`
	AccessMask   uint32 `json:"access_mask"`
	ObjectGUID   string `json:"object_guid,omitempty"`
	Inherited    bool   `json:"inherited,omitempty"`
}

// DescriptorSummary holds parsed owner, allow ACEs, deny-ACE indicators, and skipped counts.
type DescriptorSummary struct {
	OwnerSID       string
	OwnerDefaulted bool
	AllowACEs      []ParsedACE
	DenyPrincipals map[string]bool
	SkippedACEs    int
}

// ValidSID validates canonical string SID syntax (S-1-<authority>-<subauth...>).
func ValidSID(value string) bool {
	parts := strings.Split(value, "-")
	if len(parts) < 3 || len(parts) > 18 || parts[0] != "S" || parts[1] != "1" {
		return false
	}
	if _, err := strconv.ParseUint(parts[2], 10, 48); err != nil {
		return false
	}
	for _, part := range parts[3:] {
		if _, err := strconv.ParseUint(part, 10, 32); err != nil {
			return false
		}
	}
	return true
}

// ParseSID decodes a binary Windows SID (MS-DTYP 2.4.2.2).
func ParseSID(data []byte) (string, int, error) {
	if len(data) < 8 {
		return "", 0, ErrInvalidSID
	}
	rev := data[0]
	subCount := int(data[1])
	totalLen := 8 + subCount*4
	if rev != 1 || subCount > 15 || len(data) < totalLen {
		return "", 0, ErrInvalidSID
	}

	var auth uint64
	for i := 2; i < 8; i++ {
		auth = (auth << 8) | uint64(data[i])
	}

	var b strings.Builder
	fmt.Fprintf(&b, "S-%d-%d", rev, auth)
	for i := 0; i < subCount; i++ {
		off := 8 + i*4
		sub := binary.LittleEndian.Uint32(data[off : off+4])
		fmt.Fprintf(&b, "-%d", sub)
	}
	return b.String(), totalLen, nil
}

// DomainPrefixAndRID splits a domain SID (S-1-5-21-<a>-<b>-<c>-<rid>) into its domain prefix and RID.
func DomainPrefixAndRID(sid string) (string, uint32, bool) {
	if !strings.HasPrefix(sid, "S-1-5-21-") {
		return "", 0, false
	}
	idx := strings.LastIndexByte(sid, '-')
	if idx <= len("S-1-5-21-") {
		return "", 0, false
	}
	prefix := sid[:idx]
	// Ensure at least one subauthority exists after S-1-5-21.
	if strings.Count(prefix, "-") < 4 {
		return "", 0, false
	}
	rid64, err := strconv.ParseUint(sid[idx+1:], 10, 32)
	if err != nil {
		return "", 0, false
	}
	return prefix, uint32(rid64), true
}

// ParseMixedEndianGUID decodes a 16-byte binary AD GUID into lowercase canonical string form.
func ParseMixedEndianGUID(b []byte) (string, error) {
	if len(b) < 16 {
		return "", ErrTruncatedDescriptor
	}
	d1 := binary.LittleEndian.Uint32(b[0:4])
	d2 := binary.LittleEndian.Uint16(b[4:6])
	d3 := binary.LittleEndian.Uint16(b[6:8])
	return fmt.Sprintf("%08x-%04x-%04x-%02x%02x-%02x%02x%02x%02x%02x%02x",
		d1, d2, d3, b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]), nil
}

// ParseSecurityDescriptorInspect decodes an MS-DTYP self-relative binary SECURITY_DESCRIPTOR.
func ParseSecurityDescriptorInspect(raw []byte) (*DescriptorSummary, error) {
	if len(raw) < 20 {
		return nil, ErrTruncatedDescriptor
	}
	if raw[0] != 1 {
		return nil, ErrTruncatedDescriptor
	}
	control := binary.LittleEndian.Uint16(raw[2:4])
	if control&SDControlSelfRelative == 0 {
		return nil, ErrTruncatedDescriptor
	}

	summary := &DescriptorSummary{
		OwnerDefaulted: control&SDControlOwnerDefaulted != 0,
		DenyPrincipals: make(map[string]bool),
	}

	ownerOffset := int(binary.LittleEndian.Uint32(raw[4:8]))
	if ownerOffset > 0 {
		if ownerOffset >= len(raw) {
			return nil, ErrTruncatedDescriptor
		}
		ownerSID, _, err := ParseSID(raw[ownerOffset:])
		if err != nil {
			return nil, err
		}
		summary.OwnerSID = ownerSID
	}

	if control&SDControlDACLPresent == 0 {
		return summary, nil
	}
	daclOffset := int(binary.LittleEndian.Uint32(raw[16:20]))
	if daclOffset == 0 {
		return summary, nil
	}
	if daclOffset < 20 || daclOffset+8 > len(raw) {
		return nil, ErrTruncatedACL
	}

	aclRev := raw[daclOffset]
	if aclRev != 2 && aclRev != 4 {
		return nil, ErrTruncatedACL
	}
	aclSize := int(binary.LittleEndian.Uint16(raw[daclOffset+2 : daclOffset+4]))
	aceCount := int(binary.LittleEndian.Uint16(raw[daclOffset+4 : daclOffset+6]))
	if aclSize < 8 || daclOffset+aclSize > len(raw) {
		return nil, ErrTruncatedACL
	}

	pos := daclOffset + 8
	end := daclOffset + aclSize

	for i := 0; i < aceCount; i++ {
		if pos+4 > end {
			return nil, ErrTruncatedACL
		}
		aceType := raw[pos]
		aceFlags := raw[pos+1]
		aceSize := int(binary.LittleEndian.Uint16(raw[pos+2 : pos+4]))
		if aceSize < 4 || pos+aceSize > end {
			return nil, ErrTruncatedACL
		}
		body := raw[pos+4 : pos+aceSize]
		pos += aceSize

		// Inherit-only ACEs apply strictly to child objects, not the target object itself.
		if aceFlags&ACEFlagInheritOnly != 0 {
			continue
		}
		inherited := aceFlags&ACEFlagInherited != 0

		switch aceType {
		case ACETypeAccessAllowed:
			if len(body) < 12 {
				return nil, ErrTruncatedACL
			}
			mask := binary.LittleEndian.Uint32(body[0:4])
			sid, _, err := ParseSID(body[4:])
			if err != nil {
				return nil, err
			}
			for _, r := range mapStandardACEMask(mask) {
				summary.AllowACEs = append(summary.AllowACEs, ParsedACE{
					PrincipalSID: sid,
					Right:        r,
					ACEType:      "ACCESS_ALLOWED_ACE",
					AccessMask:   mask,
					Inherited:    inherited,
				})
			}

		case ACETypeAccessAllowedObject:
			if len(body) < 16 {
				return nil, ErrTruncatedACL
			}
			mask := binary.LittleEndian.Uint32(body[0:4])
			objFlags := binary.LittleEndian.Uint32(body[4:8])
			cursor := 8

			var objGUID string
			if objFlags&ACEObjectTypePresent != 0 {
				if cursor+16 > len(body) {
					return nil, ErrTruncatedACL
				}
				g, err := ParseMixedEndianGUID(body[cursor : cursor+16])
				if err != nil {
					return nil, err
				}
				objGUID = g
				cursor += 16
			}
			if objFlags&ACEInheritedObjectTypePresent != 0 {
				// If InheritedObjectType is set and ACEFlagInheritOnly is NOT set,
				// Windows only applies the ACE if the current object's class matches
				// InheritedObjectType or if ObjectType is unset. Advance past the GUID.
				if cursor+16 > len(body) {
					return nil, ErrTruncatedACL
				}
				cursor += 16
			}
			if cursor >= len(body) {
				return nil, ErrTruncatedACL
			}
			sid, _, err := ParseSID(body[cursor:])
			if err != nil {
				return nil, err
			}
			for _, r := range mapObjectACEMask(mask, objGUID) {
				summary.AllowACEs = append(summary.AllowACEs, ParsedACE{
					PrincipalSID: sid,
					Right:        r,
					ACEType:      "ACCESS_ALLOWED_OBJECT_ACE",
					AccessMask:   mask,
					ObjectGUID:   objGUID,
					Inherited:    inherited,
				})
			}

		case ACETypeAccessDenied, ACETypeAccessDeniedObject:
			sid, ok := extractDenySID(aceType, body)
			if ok {
				summary.DenyPrincipals[sid] = true
			} else {
				summary.SkippedACEs++
			}

		default:
			summary.SkippedACEs++
		}
	}
	return summary, nil
}

// ParseSecurityDescriptor preserves a concise slice return for callers needing allow ACEs only.
func ParseSecurityDescriptor(raw []byte) ([]ParsedACE, error) {
	s, err := ParseSecurityDescriptorInspect(raw)
	if err != nil {
		return nil, err
	}
	return s.AllowACEs, nil
}

func extractDenySID(aceType uint8, body []byte) (string, bool) {
	if aceType == ACETypeAccessDenied {
		if len(body) < 12 {
			return "", false
		}
		sid, _, err := ParseSID(body[4:])
		return sid, err == nil
	}
	if len(body) < 16 {
		return "", false
	}
	objFlags := binary.LittleEndian.Uint32(body[4:8])
	cursor := 8
	if objFlags&ACEObjectTypePresent != 0 {
		cursor += 16
	}
	if objFlags&ACEInheritedObjectTypePresent != 0 {
		cursor += 16
	}
	if cursor >= len(body) {
		return "", false
	}
	sid, _, err := ParseSID(body[cursor:])
	return sid, err == nil
}

// mapStandardACEMask maps non-object ACE masks where no ObjectType GUID restricts scope.
func mapStandardACEMask(mask uint32) []string {
	var rights []string
	if mask&AccessGenericAll != 0 {
		rights = append(rights, "GenericAll")
		return rights
	}
	if mask&AccessGenericWrite != 0 {
		rights = append(rights, "GenericWrite")
	}
	if mask&AccessWriteDAC != 0 {
		rights = append(rights, "WriteDacl")
	}
	if mask&AccessWriteOwner != 0 {
		rights = append(rights, "WriteOwner")
	}
	if mask&AccessDSWriteProp != 0 {
		rights = append(rights, "WriteAllProperties")
	}
	if mask&AccessDSControlAccess != 0 {
		rights = append(rights, "AllExtendedRights")
	}
	return rights
}

// mapObjectACEMask maps object-specific ACE masks to concrete Active Directory rights.
func mapObjectACEMask(mask uint32, guid string) []string {
	unrestricted := guid == "" || guid == GUIDAllZero
	if unrestricted {
		return mapStandardACEMask(mask)
	}

	var rights []string
	// WriteDacl and WriteOwner ignore ObjectType GUID restrictions in AD.
	if mask&AccessWriteDAC != 0 {
		rights = append(rights, "WriteDacl")
	}
	if mask&AccessWriteOwner != 0 {
		rights = append(rights, "WriteOwner")
	}

	effectiveWriteProp := mask&(AccessGenericAll|AccessGenericWrite|AccessDSWriteProp) != 0
	if effectiveWriteProp {
		switch guid {
		case GUIDMemberAttribute:
			rights = append(rights, "WriteMember")
		case GUIDKeyCredentialLink:
			rights = append(rights, "WriteKeyCredentialLink")
		case GUIDAllowedToActOnBehalf:
			rights = append(rights, "WriteRBCD")
		case GUIDGPLink:
			rights = append(rights, "WriteGPLink")
		case GUIDServicePrincipalName:
			rights = append(rights, "WriteSPN")
		}
	}

	if mask&AccessSelf != 0 && guid == GUIDMemberAttribute && !effectiveWriteProp {
		rights = append(rights, "SelfMembership")
	}

	effectiveControl := mask&(AccessGenericAll|AccessDSControlAccess) != 0
	if effectiveControl {
		switch guid {
		case GUIDUserForceChangePassword:
			rights = append(rights, "ForceChangePassword")
		case GUIDDSReplicationGetChanges:
			rights = append(rights, "DSReplicationGetChanges")
		case GUIDDSReplicationGetChangesAll:
			rights = append(rights, "DSReplicationGetChangesAll")
		case GUIDDSReplicationFilteredSet:
			rights = append(rights, "DSReplicationFilteredSet")
		case GUIDCertificateEnrollment, GUIDCertificateAutoEnrollment:
			rights = append(rights, "CertificateEnroll")
		}
	}
	return rights
}
