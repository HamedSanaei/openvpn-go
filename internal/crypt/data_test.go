package crypt

import (
	"bytes"
	"encoding/hex"
	"errors"
	"slices"
	"testing"
)

func TestAES192GCMIndependentVectorAndKeyLayout(t *testing.T) {
	if !aes192AvailableForTest() {
		t.Skip("AES-192-GCM constructor is unavailable in this runtime")
	}
	key := decodeHexBytes(t, "000102030405060708090a0b0c0d0e0f1011121314151617")
	nonce := decodeHexBytes(t, "101112131415161718191a1b")
	aad := decodeHexBytes(t, "28292a2b2c2d2e2f")
	plain := decodeHexBytes(t, "4145532d3139322d47434d2073796e746865746963204f70656e56504e207061636b6574")
	ciphertext := decodeHexBytes(t, "7712743832b1f1d5a7c592ac23a54799ee884df8480d4870d2d47ce0e55753e704eec911")
	tag := decodeHexBytes(t, "4345e4d255576851f49cb1e6e420c7e1")

	var material [ExporterSize]byte
	copy(material[:24], key)
	copy(material[64:72], nonce[4:])
	copy(material[128:152], key)
	copy(material[192:200], nonce[4:])
	keys, err := fromMaterial(AES192GCM, material[:])
	if err != nil {
		t.Fatal(err)
	}
	if keys.Send.ImplicitIV != [8]byte(nonce[4:]) || keys.Receive.ImplicitIV != [8]byte(nonce[4:]) {
		t.Fatalf("AES-192-GCM implicit IV offsets changed: %x %x", keys.Send.ImplicitIV, keys.Receive.ImplicitIV)
	}
	sealed := keys.Send.AEAD.Seal(nil, nonce, plain, aad)
	if !bytes.Equal(sealed, append(ciphertext, tag...)) {
		t.Fatalf("AES-192-GCM seal = %x, want ciphertext+tag %x%x", sealed, ciphertext, tag)
	}
	opened, err := keys.Send.AEAD.Open(nil, nonce, sealed, aad)
	if err != nil || !bytes.Equal(opened, plain) {
		t.Fatalf("AES-192-GCM open = %x, %v", opened, err)
	}
	if _, err := keys.Send.AEAD.Open(nil, nonce, sealed, aad); err != nil {
		t.Fatalf("AES-192-GCM open = %x, %v", opened, err)
	}
	badAAD := bytes.Clone(aad)
	badAAD[0] ^= 1
	if _, err := keys.Send.AEAD.Open(nil, nonce, sealed, badAAD); err == nil {
		t.Fatal("AES-192-GCM accepted a modified authenticated header")
	}
	for _, index := range []int{0, len(sealed) / 2, len(sealed) - 1} {
		bad := bytes.Clone(sealed)
		bad[index] ^= 1
		if _, err := keys.Send.AEAD.Open(nil, nonce, bad, aad); err == nil {
			t.Fatalf("AES-192-GCM accepted modified ciphertext/tag at %d", index)
		}
	}
	var wrong [ExporterSize]byte
	copy(wrong[:], material[:])
	wrong[0] ^= 1
	wrong[23] ^= 1
	changed, err := fromMaterial(AES192GCM, wrong[:])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Equal(changed.Send.AEAD.Seal(nil, nonce, plain, aad), sealed) {
		t.Fatal("AES-192-GCM ignored the 24th key byte")
	}
	if _, err := changed.Send.AEAD.Open(nil, nonce, sealed, aad); err == nil {
		t.Fatal("AES-192-GCM accepted decryption with the wrong key")
	}
	// Bytes between the 24-byte key and the protocol-defined implicit IV
	// offset must not participate in the AES key.
	unused := material
	unused[24] ^= 1
	unused[63] ^= 1
	same, err := fromMaterial(AES192GCM, unused[:])
	if err != nil || !bytes.Equal(same.Send.AEAD.Seal(nil, nonce, plain, aad), sealed) {
		t.Fatal("AES-192-GCM consumed material after the 24-byte key")
	}
	if _, err := fromMaterial(AES192GCM, material[:23]); !errors.Is(err, ErrDataKeys) {
		t.Fatalf("short AES-192-GCM material error = %v", err)
	}
}

func TestCipherKeyBitsAndRegistryDefaults(t *testing.T) {
	for _, tc := range []struct {
		name string
		bits int
	}{
		{AES128GCM, 128},
		{AES192GCM, 192},
		{AES256GCM, 256},
		{ChaCha20Poly1305, 256},
	} {
		if bits, ok := CipherKeyBits(tc.name); !ok || bits != tc.bits {
			t.Fatalf("CipherKeyBits(%q) = %d, %t; want %d, true", tc.name, bits, ok, tc.bits)
		}
	}
	for _, name := range []string{"", "AES-192-CBC", "BF-CBC", "AES-192-GCM ", "aes-192-gcm"} {
		if bits, ok := CipherKeyBits(name); ok || bits != 0 {
			t.Fatalf("CipherKeyBits(%q) = %d, %t; want unsupported", name, bits, ok)
		}
	}

	defaults := []string{AES256GCM, AES128GCM, ChaCha20Poly1305}
	got, err := DataCiphers(nil)
	if err != nil || !slices.Equal(got, defaults) {
		t.Fatalf("DataCiphers(nil) = %v, %v; want %v", got, err, defaults)
	}
	if slices.Contains(got, AES192GCM) {
		t.Fatal("AES-192-GCM appeared in the default offer")
	}
	again, err := DataCiphers([]string{})
	if err != nil || !slices.Equal(again, defaults) {
		t.Fatalf("DataCiphers(empty) = %v, %v; want %v", again, err, defaults)
	}
	got[0] = "mutated"
	again, _ = DataCiphers(nil)
	if again[0] != AES256GCM {
		t.Fatal("default offer slice was not detached")
	}

	explicit := []string{AES192GCM}
	validated, err := DataCiphers(explicit)
	if err != nil || !slices.Equal(validated, explicit) {
		t.Fatalf("DataCiphers(AES-192-GCM) = %v, %v", validated, err)
	}
	explicit[0] = AES128GCM
	validated[0] = AES256GCM
	if next, _ := DataCiphers([]string{AES192GCM}); !slices.Equal(next, []string{AES192GCM}) {
		t.Fatal("explicit offer argument or result was not detached")
	}
	if all, err := DataCiphers([]string{AES192GCM, AES256GCM, AES128GCM, ChaCha20Poly1305}); err != nil ||
		!slices.Equal(all, []string{AES192GCM, AES256GCM, AES128GCM, ChaCha20Poly1305}) {
		t.Fatalf("complete explicit offer = %v, %v", all, err)
	}
	for _, invalid := range [][]string{
		{"AES-256-CBC"}, {"BF-CBC"}, {""}, {AES192GCM, AES192GCM}, {AES256GCM, AES256GCM},
		{AES256GCM, AES192GCM, AES128GCM, ChaCha20Poly1305, AES256GCM},
		{AES256GCM, "CHACHA20-POLY1305 "},
	} {
		if next, err := DataCiphers(invalid); !errors.Is(err, ErrDataKeys) || next != nil {
			t.Fatalf("DataCiphers(%v) = %v, %v; want ErrDataKeys", invalid, next, err)
		}
	}
}

func TestClassicDataCiphersValidation(t *testing.T) {
	defaults := []string{AES256GCM, AES128GCM}
	offer, err := ClassicDataCiphers(nil)
	if err != nil || !slices.Equal(offer, defaults) {
		t.Fatalf("ClassicDataCiphers(nil) = %v, %v; want %v", offer, err, defaults)
	}
	if slices.Contains(offer, AES192GCM) || slices.Contains(offer, ChaCha20Poly1305) {
		t.Fatalf("classic default offer = %v", offer)
	}
	offer[0] = "mutated"
	next, _ := ClassicDataCiphers(nil)
	if next[0] != AES256GCM {
		t.Fatal("classic default offer slice was not detached")
	}
	for _, valid := range [][]string{
		{AES192GCM},
		{AES192GCM, AES256GCM, AES128GCM},
		{AES128GCM, AES256GCM},
	} {
		got, err := ClassicDataCiphers(valid)
		if err != nil || !slices.Equal(got, valid) {
			t.Fatalf("ClassicDataCiphers(%v) = %v, %v", valid, got, err)
		}
	}
	for _, invalid := range [][]string{
		{ChaCha20Poly1305},
		{AES256GCM, ChaCha20Poly1305},
		{AES192GCM, ChaCha20Poly1305},
		{"AES-256-CBC"},
		{""},
		{AES192GCM, AES192GCM},
		{AES192GCM, AES256GCM, AES128GCM, ChaCha20Poly1305},
	} {
		if got, err := ClassicDataCiphers(invalid); !errors.Is(err, ErrDataKeys) || got != nil {
			t.Fatalf("ClassicDataCiphers(%v) = %v, %v; want ErrDataKeys", invalid, got, err)
		}
	}
}

func decodeHexBytes(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(value)
	if err != nil {
		t.Fatal(err)
	}
	return out
}

func aes192AvailableForTest() bool {
	// Runtime FIPS availability is tested through client TestRuntimeCipherOffer.
	// Direct construction remains usable unless the Go runtime rejects GCM.
	var synthetic [128]byte
	_, err := direction(AES192GCM, synthetic[:])
	return err == nil
}
