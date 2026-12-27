package crypt

import (
	"crypto/aes"
	"crypto/cipher"
	"errors"
	"math"
	"slices"
	"sync"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	AES256GCM        = "AES-256-GCM"
	AES192GCM        = "AES-192-GCM"
	AES128GCM        = "AES-128-GCM"
	ChaCha20Poly1305 = "CHACHA20-POLY1305"
	ExporterLabel    = "EXPORTER-OpenVPN-datakeys"
	ExporterSize     = 256
)

var (
	// defaultDataCiphers preserves the existing default offer and order.
	defaultDataCiphers = [...]string{AES256GCM, AES128GCM, ChaCha20Poly1305}
	// supportedDataCiphers includes explicit-only AES-192-GCM.
	supportedDataCiphers = [...]string{AES256GCM, AES192GCM, AES128GCM, ChaCha20Poly1305}
)

var ErrDataKeys = errors.New("invalid OpenVPN data key material or cipher")

// CipherKeyBits returns the native key size in bits for a supported data
// cipher. It is shared by data-key setup and key-method option generation.
func CipherKeyBits(name string) (int, bool) {
	switch name {
	case AES128GCM:
		return 128, true
	case AES192GCM:
		return 192, true
	case AES256GCM, ChaCha20Poly1305:
		return 256, true
	default:
		return 0, false
	}
}

// DataCiphers validates and copies the AEAD offer. An empty offer selects the
// existing default offer (AES-256-GCM, AES-128-GCM, CHACHA20-POLY1305).
// AES-192-GCM is supported but must be listed explicitly.
func DataCiphers(allowed []string) ([]string, error) {
	if len(allowed) == 0 {
		return slices.Clone(defaultDataCiphers[:]), nil
	}
	if len(allowed) > len(supportedDataCiphers) {
		return nil, ErrDataKeys
	}
	for i, name := range allowed {
		if !slices.Contains(supportedDataCiphers[:], name) || slices.Contains(allowed[:i], name) {
			return nil, ErrDataKeys
		}
	}
	return slices.Clone(allowed), nil
}

// ClassicDataCiphers validates the explicit classic KM2 AEAD offer. An empty
// offer selects the classic default AES-256-GCM:AES-128-GCM; unlike the modern
// default, ChaCha20-Poly1305 is never included and explicit ChaCha offers are
// rejected. Callers still apply runtime availability checks and detach copies.
func ClassicDataCiphers(allowed []string) ([]string, error) {
	if len(allowed) == 0 {
		return []string{AES256GCM, AES128GCM}, nil
	}
	ciphers, err := DataCiphers(allowed)
	if err != nil {
		return nil, err
	}
	for _, name := range ciphers {
		if name == ChaCha20Poly1305 {
			return nil, ErrDataKeys
		}
	}
	return ciphers, nil
}

// Probe the same nonce-taking constructors used for the actual data channel
// for every supported cipher, including explicit-only AES-192-GCM. Go applies
// runtime cryptographic mode restrictions for the whole process.
var runtimeCiphers = sync.OnceValue(func() map[string]bool {
	available := make(map[string]bool, len(supportedDataCiphers))
	var synthetic [128]byte
	for _, name := range supportedDataCiphers {
		_, err := direction(name, synthetic[:])
		available[name] = err == nil
	}
	return available
})

// RuntimeDataCiphers filters a validated default offer and rejects an explicit
// offer containing any cipher unavailable in this Go runtime. The caller
// owns the validated slice and must use the returned offer.
func RuntimeDataCiphers(offer []string, explicit bool) ([]string, error) {
	available := runtimeCiphers()
	if explicit {
		for _, name := range offer {
			if !available[name] {
				return nil, ErrDataKeys
			}
		}
	} else {
		offer = slices.DeleteFunc(offer, func(name string) bool { return !available[name] })
	}
	if len(offer) == 0 {
		return nil, ErrDataKeys
	}
	return offer, nil
}

type Direction struct {
	AEAD       cipher.AEAD
	ImplicitIV [8]byte
}

type DataKeys struct {
	Send, Receive Direction
	PacketLimit   uint32
}

// Peer returns the opposite endpoint's view of this generation. Each
// direction includes both its AEAD and its implicit IV. This copies key
// references only. Each endpoint owns its own counters and replay windows.
func (keys DataKeys) Peer() DataKeys {
	keys.Send, keys.Receive = keys.Receive, keys.Send
	return keys
}

type Derivation string

const (
	TLSExporter Derivation = "tls_exporter"
	ClassicKM2  Derivation = "classic_km2"
)

// ExportDataKeys derives client-oriented keys from the verified control TLS
// exporter. Send is client-to-server. The TLS server takes Peer once.
func ExportDataKeys(export func(string, []byte, int) ([]byte, error), name string) (DataKeys, error) {
	material, err := export(ExporterLabel, nil, ExporterSize)
	defer clear(material)
	if err != nil || len(material) != ExporterSize {
		return DataKeys{}, ErrDataKeys
	}
	return fromMaterial(name, material)
}

func fromMaterial(name string, material []byte) (DataKeys, error) {
	if len(material) != ExporterSize {
		return DataKeys{}, ErrDataKeys
	}
	tx, err := direction(name, material[:128])
	if err != nil {
		return DataKeys{}, err
	}
	rx, err := direction(name, material[128:])
	if err != nil {
		return DataKeys{}, err
	}
	limit := uint32(math.MaxUint32)
	if name != ChaCha20Poly1305 {
		limit = 1 << 24
	}
	return DataKeys{Send: tx, Receive: rx, PacketLimit: limit}, nil
}

func direction(name string, material []byte) (Direction, error) {
	bits, ok := CipherKeyBits(name)
	if !ok || len(material) < 72 {
		return Direction{}, ErrDataKeys
	}
	var aead cipher.AEAD
	var err error
	switch name {
	case AES256GCM, AES192GCM, AES128GCM:
		block, blockErr := aes.NewCipher(material[:bits/8])
		if blockErr != nil {
			return Direction{}, ErrDataKeys
		}
		aead, err = cipher.NewGCM(block)
	case ChaCha20Poly1305:
		aead, err = chacha20poly1305.New(material[:bits/8])
	}
	if err != nil {
		return Direction{}, ErrDataKeys
	}
	var iv [8]byte
	copy(iv[:], material[64:])
	return Direction{AEAD: aead, ImplicitIV: iv}, nil
}
