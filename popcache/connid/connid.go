package lbconnid

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"
	"os"
	"sync"

	"github.com/quic-go/quic-go"
)

// QUICLBConnIDGenerator issues QUIC-LB connection IDs (draft-ietf-quic-load-balancers)
// for the active config: the first 3 bits carry the config ID (the "config rotation"
// codepoint) and the rest is the server ID + nonce, encrypted with that config's key.
// The control plane assigns the config ID together with the key (SetConfig), so every
// node issues the same codepoint for the same key and the load balancer can pick the
// key by it. Without a config the codepoint is 0b111 and the CID is not encrypted.
type QUICLBConnIDGenerator struct {
	rw        sync.RWMutex // Ensure thread-safe access to the generator
	serverID  uint32
	sharedKey cipher.Block // nil until SetConfig
	rawKey    []byte       // the key sharedKey was made from, to make a repeated SetConfig a no-op
	configID  uint8        // the active config's codepoint; meaningful only while sharedKey != nil
	connIDLen uint8
}

// MaxConfigID is the highest config ID a config may use; UnconfiguredConfigID (0b111)
// is reserved for CIDs issued without a config (draft-ietf-quic-load-balancers §3.1).
const (
	MaxConfigID          = 6
	UnconfiguredConfigID = 7
)

// KeyLen is the only key length the load balancer accepts: its decrypt is AES-128.
const KeyLen = 16

const QUICLB_DEBUG_ENV = "QUICLB_DEBUG"

func printDebugInfo(format string, args ...interface{}) {
	if v, ok := os.LookupEnv(QUICLB_DEBUG_ENV); ok && v == "1" {
		fmt.Printf(format, args...)
	}
}

const FirstByteOfQUICLBSize = 1  // 1 byte for first byte
const LBConnectionIDHeadSize = 4 // 1 byte for first byte, 4 bytes for server ID, 12 bytes for padding
const LeastRequiredNonceSize = 4
const MinConnectionIDSize = FirstByteOfQUICLBSize + LBConnectionIDHeadSize + LeastRequiredNonceSize // Minimum size of the connection ID
const MaxConnectionIDSize = 20

var _ [MaxConnectionIDSize - MinConnectionIDSize]uint8 // must be positive

// NewQUICLBConnIDGenerator returns a generator with no config: it issues 0b111 CIDs
// until SetConfig.
func NewQUICLBConnIDGenerator(serverID uint32, connIDLen uint8) *QUICLBConnIDGenerator {
	if connIDLen < MinConnectionIDSize || connIDLen > MaxConnectionIDSize {
		panic(fmt.Errorf("connIDLen must be between 9 and 20, got %d", connIDLen))
	}
	return &QUICLBConnIDGenerator{
		serverID:  serverID,
		connIDLen: connIDLen,
	}
}

/*
**
# 'input_bytes' is drawn from one half of the plaintext.  It forms
# the N most significant octets of the output, where N is half the
# 'length' argument, rounded up, and thus a number between 3 and 10,
#  inclusive.
# 'Zeropad' is a set of 14-N octets set to zero.
# 'length' is an 8-bit integer that reports the sum of the
# configured nonce length and server id length in octets, and forms
# the fifteenth octet of the output.  The 'length' argument MUST NOT
# exceed 19 and MUST NOT be less than 5.
# 'pass' is an 8-bit integer that reports the 'pass' argument of the
# algorithm, and forms the sixteenth (least significant) octet of
# the output.  It guarantees that the cryptographic input of every
# pass of the algorithm is unique.
format ExpandResult:

	input_bytes :[3..=10]u8
	zero_padding :[14 - input_bytes.length]u8
	full_connection_id_len :u8 # exclude the first octet
	full_connection_id_len >= 5 && full_connection_id_len <= 19
	pass :u8 # for cryptographic input uniqueness
*/
func expand(conn_id_len uint8, pass uint8, input []byte) [16]byte {
	if len(input) < 3 || len(input) > 10 {
		panic("input must be between 3 and 10 bytes")
	}
	if conn_id_len < 5 || conn_id_len > 19 {
		panic("conn_id_len must be between 5 and 19")
	}
	var output [16]byte
	copy(output[:], input)
	output[14] = conn_id_len
	output[15] = pass
	return output
}

func truncate(input [16]byte, length uint8) []byte {
	if length > 16 {
		panic("length must not exceed 16")
	}
	return input[:length]
}

func generateConnectionID(key cipher.Block, plainCID []byte) ([]byte, error) {
	if len(plainCID) < 6 || len(plainCID) > 20 {
		return nil, fmt.Errorf("invalid connection ID length: %d", len(plainCID))
	}
	printDebugInfo("DEBUG: Plain CID: %x\n", plainCID)
	if key == nil {
		printDebugInfo("DEBUG: No encryption key provided, returning plain CID\n")
		return plainCID, nil // No encryption, return the plain CID
	}
	var fullLen uint8 = uint8(len(plainCID) - 1) // Exclude the first octet
	if fullLen == 16 {
		var buffer [17]byte
		buffer[0] = plainCID[0]               // First byte remains unchanged
		key.Encrypt(buffer[1:], plainCID[1:]) // Encrypt the rest
		return buffer[:], nil                 // Return the full connection ID including the first octet
	}
	var isOdd bool = fullLen&1 == 1
	var halfLen uint8 = (fullLen + 1) / 2 // Round up to the nearest whole number
	var rightStart uint8 = fullLen - halfLen
	var encryptTarget = plainCID[1:]
	var left [10]byte
	var right [10]byte
	copy(left[:], encryptTarget[:halfLen])     // left part
	copy(right[:], encryptTarget[rightStart:]) // right part
	if isOdd {
		left[halfLen-1] &= 0xf0 // clear the last 4 bits of left part
		right[0] &= 0x0f        // clear the first 4 bits of right part
	}
	round := func(input []byte, output []byte, pass uint8, name_in, name_out string) {
		temporary := expand(fullLen, pass, input[:])
		printDebugInfo("DEBUG: pass_%d_key = %032x\n", pass, temporary)
		key.Encrypt(temporary[:], temporary[:]) // Encrypt left part
		subtle.XORBytes(output[:], output[:], truncate(temporary, 10))
		if isOdd { // the boundary nibbles exist only to split the shared middle octet; an even fullLen has none to protect (draft-ietf-quic-load-balancers, l4lb lb.c)
			if pass%2 == 0 {
				output[len(output)-1] &= 0xf0
			} else {
				output[0] &= 0x0f
			}
		}
		printDebugInfo("DEBUG: round %d: %s=%020x %s=%020x\n", pass, name_in, input, name_out, output)
	}
	printDebugInfo("DEBUG: Initial left: %020x, right: %020x\n", left, right)
	round(left[:halfLen], right[:halfLen], 1, "left_0", "right_1")
	round(right[:halfLen], left[:halfLen], 2, "right_1", "left_1")
	round(left[:halfLen], right[:halfLen], 3, "left_1", "right_2")
	round(right[:halfLen], left[:halfLen], 4, "right_2", "left_2")
	var cipherCID [20]byte
	cipherCID[0] = plainCID[0]                      // First byte remains unchanged
	copy(cipherCID[1:], left[:halfLen])             // Copy the left part
	copy(cipherCID[1+rightStart:], right[:halfLen]) // Copy the right part
	if isOdd {
		cipherCID[halfLen] = (left[halfLen-1] & 0xf0) | (right[0] & 0x0f)
	}
	printDebugInfo("DEBUG: Final left: %020x, right: %020x\n", left, right)
	printDebugInfo("DEBUG: Final CID: %040x\n", cipherCID)
	return cipherCID[:fullLen+1], nil // Return the full connection ID including the first octet
}

func (g *QUICLBConnIDGenerator) GenerateConnectionID() (quic.ConnectionID, error) {
	var cid [20]byte
	if _, err := rand.Read(cid[:g.connIDLen]); err != nil {
		return quic.ConnectionID{}, fmt.Errorf("generating conn ID failed: %w", err)
	}
	g.rw.RLock()
	configID := g.configID
	sharedKey := g.sharedKey
	serverID := g.serverID
	g.rw.RUnlock()
	if sharedKey == nil {
		printDebugInfo("DEBUG: No shared key, set rotation bit 0b111\n")
		configID = UnconfiguredConfigID
	}
	v := &LBConnectionIDHead{}
	v.Decode(cid[:])
	v.FirstByte.SetConfigRotation(configID)
	v.ServerId = serverID
	plainCIDHead := v.MustEncode()
	copy(cid[:], plainCIDHead)
	cipherCID, err := generateConnectionID(sharedKey, cid[:g.connIDLen])
	if err != nil {
		return quic.ConnectionID{}, fmt.Errorf("generating conn ID failed: %w", err)
	}
	return quic.ConnectionIDFromBytes(cipherCID[:]), nil
}

func (g *QUICLBConnIDGenerator) ConnectionIDLen() int {
	return int(g.connIDLen)
}

func (g *QUICLBConnIDGenerator) SetServerID(serverID uint32) {
	g.rw.Lock()
	g.serverID = serverID
	g.rw.Unlock()
}

func (g *QUICLBConnIDGenerator) ServerID() uint32 {
	g.rw.RLock()
	defer g.rw.RUnlock()
	return g.serverID
}

// ConfigID returns the codepoint new CIDs carry: the active config's ID, or
// UnconfiguredConfigID before SetConfig.
func (g *QUICLBConnIDGenerator) ConfigID() uint8 {
	g.rw.RLock()
	defer g.rw.RUnlock()
	if g.sharedKey == nil {
		return UnconfiguredConfigID
	}
	return g.configID
}

// SetConfig makes (id, key) the active config: every CID issued after it carries id
// and is encrypted with key, and none is issued with the previous config (draft §3.1,
// MUST NOT). The load balancers must already accept (id, key) (§3.1: configs go to
// load balancers before servers); the control plane does not order that yet. The
// same (id, key) again changes nothing (the control plane re-sends the set on every
// reconnect) and reports changed=false. id 7 (0b111) is reserved and refused.
func (g *QUICLBConnIDGenerator) SetConfig(id uint8, key []byte) (changed bool, err error) {
	if id > MaxConfigID {
		return false, fmt.Errorf("QUIC-LB config ID %d out of range 0..%d (%d is reserved)", id, MaxConfigID, UnconfiguredConfigID)
	}
	if len(key) != KeyLen {
		return false, fmt.Errorf("QUIC-LB key must be %d bytes long, got %d", KeyLen, len(key))
	}
	g.rw.Lock()
	defer g.rw.Unlock()
	if g.sharedKey != nil && g.configID == id && bytes.Equal(g.rawKey, key) {
		return false, nil
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return false, fmt.Errorf("failed to create AES cipher: %w", err)
	}
	g.sharedKey = block
	g.rawKey = append([]byte(nil), key...)
	g.configID = id
	return true, nil
}

// DeriveKey derives a key of n bytes from the active config's key, for the use that
// info names: every server with the same config derives the same one. ok is false
// before SetConfig.
func (g *QUICLBConnIDGenerator) DeriveKey(info string, n int) (key []byte, ok bool, err error) {
	g.rw.RLock()
	defer g.rw.RUnlock()
	if g.sharedKey == nil {
		return nil, false, nil
	}
	key, err = hkdf.Key(sha256.New, g.rawKey, nil, info, n)
	return key, err == nil, err
}

var _ quic.ConnectionIDGenerator = &QUICLBConnIDGenerator{}
