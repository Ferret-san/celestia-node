// Package commonware verifies headers of chains finalized by Commonware simplex consensus
// (github.com/celestiaorg/commonware-abci, engine abci-simplex) instead of Tendermint.
//
// A Commonware node serves celestia-core's BlockAPI with Tendermint-shaped headers whose commits
// carry the ed25519 signatures of the simplex finalization certificate. Those signatures are over
// simplex's finalize vote, not Tendermint's canonical vote, so they are checked here, together with
// a per-height Proof that binds the Tendermint-shaped header to the certified block:
//
//	Proof  = version u8 (1) | height_offset i64 | epoch u64 | view u64 | parent_view u64
//	         | header_len u32 | header
//	       | version u8 (3) | height_offset i64 | epoch u64 | view u64 | parent_view u64
//	         | n u32 | n x (len u32, header)    certified block first, the header's block last
//
// Version 3 (2 is Multimmit's proof kind) proves a block that simplex finalized through a
// descendant's certificate (its own finalize votes never reached a quorum, so no certificate for
// it exists): each header's parent digest is the sha256 of the next, so the certificate finalizes
// the whole chain.
//
//	header = version u8 (2) | parent [32] | height u64 | timestamp_ms u64 | view u64
//	         | proposer [32] | txs_digest [32] | body_digest [32]
//	         | attested u64 | attestation: 0 | 1 height u64, len u32, app_hash
//	         | data:       0 | 1 square_size u64, len u32, data_root
//	         | transition: 0 | 1 epoch u64, height u64, block [32], len u32, app_hash,
//	                            len u32, epoch_config, n u32, n x (key [32], sig [64])
//
// (big-endian). The certified block digest is sha256(header). Finalize votes sign
//
//	uvarint(len(ns)) | ns | uvarint(epoch) | uvarint(view) | uvarint(parent_view) | digest
//
// with ns = "_COMMONWARE_ABCI_SIMPLEX_" | chain_id | "_FINALIZE", and a certificate needs signers
// holding more than 2/3 of the epoch's voting power.
//
// App hashes: simplex finalizes blocks before executing them, so a block can't commit to the state
// after its parent when it is proposed. Instead blocks carry attestations: "executing height k gave
// app hash X", which validators check against their own state before voting. A certified block
// therefore certifies its attestation (see Proof.CertifiedAppHash and VerifyAppHash); the
// Tendermint-shaped header's AppHash (state after height-1) is checked by VerifyHeader when the
// block attests its own parent, and can be checked against a later attesting header otherwise.
package commonware

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

const (
	ProofVersion       = 1
	ProofVersionChain  = 3
	maxChain           = 256
	LightHeaderVersion = 2

	namespace           = "_COMMONWARE_ABCI_SIMPLEX_"
	finalizeSuffix      = "_FINALIZE"
	transitionNamespace = "_COMMONWARE_ABCI_SIMPLEX_TRANSITION_"

	maxValidators = 1 << 16
)

// Proof binds a Tendermint-shaped header to a Commonware-certified block.
type Proof struct {
	HeightOffset int64
	Epoch        uint64
	View         uint64
	ParentView   uint64
	// Header is the light header of the block the Tendermint-shaped header describes.
	Header LightHeader
	// HeaderBytes is its encoding; its sha256 is the block digest (the commit's BlockID).
	HeaderBytes []byte
	// Certified is the light header the certificate signs: Header itself (version 1) or a
	// descendant in the same epoch (version 2), linked to it by parent digests.
	Certified      LightHeader
	CertifiedBytes []byte
}

// LightHeader is the part of a simplex block that light clients need.
type LightHeader struct {
	Parent      [32]byte
	Height      uint64
	TimestampMs uint64
	View        uint64
	Proposer    [32]byte
	TxsDigest   [32]byte
	BodyDigest  [32]byte
	// Attested is the highest attested (consensus) height on the block's chain.
	Attested    uint64
	Attestation *Attestation
	HasData     bool
	SquareSize  uint64
	DataRoot    []byte
	Transition  *Transition
}

// Attestation is a block's claim that executing (consensus) height Height produced AppHash.
type Attestation struct {
	Height  uint64
	AppHash []byte
}

// Transition is an epoch transition certificate: validators of the previous epoch sign the next
// epoch's configuration.
type Transition struct {
	Epoch      uint64
	Height     uint64
	Block      [32]byte
	AppHash    []byte
	Config     []byte
	Validators []ConfigValidator
	Signatures []KeySig
}

type ConfigValidator struct {
	Key   [32]byte
	Power uint64
}

type KeySig struct {
	Key [32]byte
	Sig [64]byte
}

// Digest is the digest of the header's block.
func (p *Proof) Digest() []byte {
	d := sha256.Sum256(p.HeaderBytes)
	return d[:]
}

// CertifiedDigest is the digest the finalization certificate signs.
func (p *Proof) CertifiedDigest() []byte {
	d := sha256.Sum256(p.CertifiedBytes)
	return d[:]
}

// AbciHeight is the ABCI (Tendermint) height of the block.
func (p *Proof) AbciHeight() int64 {
	return p.HeightOffset + int64(p.Header.Height)
}

// CertifiedAppHash returns the state root the block certifies, if it carries an attestation: the
// app hash after executing ABCI height `height` (the AppHash of the header at height+1). Only
// meaningful once the header carrying this proof has been verified.
func (p *Proof) CertifiedAppHash() (height int64, appHash []byte, ok bool) {
	a := p.Header.Attestation
	if a == nil {
		return 0, nil, false
	}
	return p.HeightOffset + int64(a.Height), a.AppHash, true
}

type reader struct {
	b   []byte
	err error
}

func (r *reader) take(n int) []byte {
	if r.err != nil {
		return nil
	}
	if n < 0 || len(r.b) < n {
		r.err = errors.New("commonware: truncated")
		return nil
	}
	out := r.b[:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) u8() uint8 {
	b := r.take(1)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u32() uint32 {
	b := r.take(4)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) u64() uint64 {
	b := r.take(8)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (r *reader) fixed32() (out [32]byte) {
	copy(out[:], r.take(32))
	return out
}

func (r *reader) bytes(max int) []byte {
	n := r.u32()
	if r.err == nil && int(n) > max {
		r.err = fmt.Errorf("commonware: field too long (%d)", n)
		return nil
	}
	return r.take(int(n))
}

func (r *reader) uvarint() uint64 {
	if r.err != nil {
		return 0
	}
	v, n := binary.Uvarint(r.b)
	if n <= 0 {
		r.err = errors.New("commonware: bad varint")
		return 0
	}
	r.b = r.b[n:]
	return v
}

func (r *reader) done() error {
	if r.err == nil && len(r.b) != 0 {
		return fmt.Errorf("commonware: %d trailing bytes", len(r.b))
	}
	return r.err
}

// ParseProof decodes a proof.
func ParseProof(b []byte) (*Proof, error) {
	r := &reader{b: b}
	version := r.u8()
	if r.err == nil && version != ProofVersion && version != ProofVersionChain {
		return nil, fmt.Errorf("commonware: unsupported proof version %d", version)
	}
	p := &Proof{
		HeightOffset: int64(r.u64()),
		Epoch:        r.u64(),
		View:         r.u64(),
		ParentView:   r.u64(),
	}
	n := uint32(1)
	if version == ProofVersionChain {
		n = r.u32()
		if r.err == nil && (n < 2 || n > maxChain+1) {
			return nil, fmt.Errorf("commonware: bad header chain length %d", n)
		}
	}
	raw := make([][]byte, 0, n)
	for i := uint32(0); i < n && r.err == nil; i++ {
		raw = append(raw, r.bytes(1<<24))
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	var prev *LightHeader
	for i, hb := range raw {
		h, err := ParseLightHeader(hb)
		if err != nil {
			return nil, err
		}
		if prev != nil {
			d := sha256.Sum256(hb)
			if prev.Parent != d || prev.Height != h.Height+1 {
				return nil, fmt.Errorf("commonware: header chain broken at %d", i)
			}
		}
		prev = h
	}
	p.CertifiedBytes, p.HeaderBytes = raw[0], raw[len(raw)-1]
	c, _ := ParseLightHeader(p.CertifiedBytes)
	h, _ := ParseLightHeader(p.HeaderBytes)
	p.Certified, p.Header = *c, *h
	return p, nil
}

// ParseLightHeader decodes a light header.
func ParseLightHeader(b []byte) (*LightHeader, error) {
	r := &reader{b: b}
	if v := r.u8(); r.err == nil && v != LightHeaderVersion {
		return nil, fmt.Errorf("commonware: unsupported light header version %d", v)
	}
	h := &LightHeader{
		Parent:      r.fixed32(),
		Height:      r.u64(),
		TimestampMs: r.u64(),
		View:        r.u64(),
		Proposer:    r.fixed32(),
		TxsDigest:   r.fixed32(),
		BodyDigest:  r.fixed32(),
		Attested:    r.u64(),
	}
	switch r.u8() {
	case 0:
	case 1:
		h.Attestation = &Attestation{Height: r.u64(), AppHash: r.bytes(64)}
	default:
		r.err = errors.New("commonware: bad attestation flag")
	}
	if a := h.Attestation; r.err == nil && a != nil && (a.Height != h.Attested || a.Height >= h.Height) {
		r.err = errors.New("commonware: inconsistent attestation height")
	}
	switch r.u8() {
	case 0:
	case 1:
		h.HasData = true
		h.SquareSize = r.u64()
		h.DataRoot = r.bytes(64)
	default:
		r.err = errors.New("commonware: bad data flag")
	}
	switch r.u8() {
	case 0:
	case 1:
		t := &Transition{
			Epoch:  r.u64(),
			Height: r.u64(),
			Block:  r.fixed32(),
		}
		t.AppHash = r.bytes(64)
		t.Config = r.bytes(1 << 22)
		n := r.u32()
		if r.err == nil && n > maxValidators {
			r.err = errors.New("commonware: too many transition signatures")
		}
		for i := uint32(0); i < n && r.err == nil; i++ {
			var ks KeySig
			ks.Key = r.fixed32()
			copy(ks.Sig[:], r.take(64))
			t.Signatures = append(t.Signatures, ks)
		}
		if r.err == nil {
			vals, err := parseConfigValidators(t.Config)
			if err != nil {
				return nil, err
			}
			t.Validators = vals
		}
		h.Transition = t
	default:
		r.err = errors.New("commonware: bad transition flag")
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	return h, nil
}

// parseConfigValidators reads the validator list at the start of an encoded EpochConfig
// (Commonware codec: uvarint count, then count x (key [32], uvarint power)); the registry that
// follows only matters through the config digest.
func parseConfigValidators(config []byte) ([]ConfigValidator, error) {
	r := &reader{b: config}
	n := r.uvarint()
	if r.err == nil && n > maxValidators {
		return nil, errors.New("commonware: too many validators in epoch config")
	}
	vals := make([]ConfigValidator, 0, n)
	for i := uint64(0); i < n && r.err == nil; i++ {
		v := ConfigValidator{Key: r.fixed32(), Power: r.uvarint()}
		vals = append(vals, v)
	}
	if r.err != nil {
		return nil, r.err
	}
	return vals, nil
}

// ValidatorSet is the Tendermint validator set of an epoch configuration.
func (t *Transition) ValidatorSet() (*types.ValidatorSet, error) {
	vals := make([]*types.Validator, 0, len(t.Validators))
	for _, v := range t.Validators {
		if v.Power == 0 || v.Power > uint64(types.MaxTotalVotingPower) {
			return nil, errors.New("commonware: invalid validator power")
		}
		vals = append(vals, types.NewValidator(ed25519.PubKey(bytes.Clone(v.Key[:])), int64(v.Power)))
	}
	return types.NewValidatorSet(vals), nil
}

func appendUvarint(b []byte, v uint64) []byte {
	return binary.AppendUvarint(b, v)
}

func signedPayload(ns, msg []byte) []byte {
	out := appendUvarint(nil, uint64(len(ns)))
	out = append(out, ns...)
	return append(out, msg...)
}

// FinalizePayload is the exact byte string a validator's ed25519 key signs to finalize `digest`.
func FinalizePayload(chainID string, epoch, view, parentView uint64, digest []byte) []byte {
	ns := []byte(namespace + chainID + finalizeSuffix)
	msg := appendUvarint(nil, epoch)
	msg = appendUvarint(msg, view)
	msg = appendUvarint(msg, parentView)
	msg = append(msg, digest...)
	return signedPayload(ns, msg)
}

// TransitionPayload is what validators of epoch-1 sign to certify epoch's configuration.
func TransitionPayload(chainID string, t *Transition) []byte {
	msg := binary.BigEndian.AppendUint64(nil, t.Epoch)
	msg = binary.BigEndian.AppendUint64(msg, t.Height)
	msg = append(msg, t.Block[:]...)
	msg = appendUvarint(msg, uint64(len(t.AppHash)))
	msg = append(msg, t.AppHash...)
	cd := sha256.Sum256(t.Config)
	msg = append(msg, cd[:]...)
	return signedPayload([]byte(transitionNamespace+chainID), msg)
}

// SignedPower verifies the commit's signatures over the proof's finalize vote against `vals` and
// returns the power of the distinct members of `vals` with valid signatures. Signatures from keys
// outside `vals` are ignored; an invalid signature from a member is an error.
func SignedPower(chainID string, p *Proof, commit *types.Commit, vals *types.ValidatorSet) (int64, error) {
	payload := FinalizePayload(chainID, p.Epoch, p.View, p.ParentView, p.CertifiedDigest())
	seen := make(map[string]bool)
	var power int64
	for i, cs := range commit.Signatures {
		if cs.BlockIDFlag != types.BlockIDFlagCommit {
			continue
		}
		_, val := vals.GetByAddress(cs.ValidatorAddress)
		if val == nil {
			continue
		}
		key := string(cs.ValidatorAddress)
		if seen[key] {
			return 0, fmt.Errorf("commonware: duplicate signature from %X", cs.ValidatorAddress)
		}
		seen[key] = true
		if !val.PubKey.VerifySignature(payload, cs.Signature) {
			return 0, fmt.Errorf("commonware: invalid signature #%d from %X", i, cs.ValidatorAddress)
		}
		power += val.VotingPower
	}
	return power, nil
}

func moreThan(signed, total int64, num, den int64) bool {
	// signed/total > num/den, without overflow for powers below MaxTotalVotingPower.
	return total > 0 && signed*den > total*num
}

// VerifyHeader checks that `raw` and `commit` describe a block finalized by `vals` (> 2/3 of its
// power) according to the proof. It replaces Tendermint's `RawHeader.Hash() == BlockID.Hash` and
// `VerifyCommitLight` checks; the caller still checks `ValidatorsHash`, `DataHash` vs the DAH, etc.
func VerifyHeader(raw *types.Header, commit *types.Commit, vals *types.ValidatorSet, proof []byte) error {
	p, err := ParseProof(proof)
	if err != nil {
		return err
	}
	h := &p.Header
	if !bytes.Equal(commit.BlockID.Hash, p.Digest()) {
		return fmt.Errorf("commonware: commit is for block %X, proof is for %X", commit.BlockID.Hash, p.Digest())
	}
	if p.AbciHeight() != raw.Height || commit.Height != raw.Height {
		return fmt.Errorf("commonware: height mismatch: header %d, commit %d, proof %d",
			raw.Height, commit.Height, p.AbciHeight())
	}
	if p.Certified.View != p.View {
		return fmt.Errorf("commonware: certified block view %d, certificate view %d", p.Certified.View, p.View)
	}
	// The first block's parent is simplex's genesis block, which has no header (Tendermint's first
	// header has no LastBlockID either); every later header must link to the certified parent.
	if h.Height > 1 && !bytes.Equal(raw.LastBlockID.Hash, h.Parent[:]) {
		return fmt.Errorf("commonware: header parent %X, certified parent %X", raw.LastBlockID.Hash, h.Parent)
	}
	if want := time.UnixMilli(int64(h.TimestampMs)).UTC(); !raw.Time.Equal(want) {
		return fmt.Errorf("commonware: header time %v, certified time %v", raw.Time, want)
	}
	if !h.HasData {
		return errors.New("commonware: certified block has no data root")
	}
	if !bytes.Equal(raw.DataHash, h.DataRoot) {
		return fmt.Errorf("commonware: header data hash %X, certified data root %X", raw.DataHash, h.DataRoot)
	}
	// The header's AppHash is the state after height-1; it is certified when this block attests
	// exactly that height.
	if attHeight, appHash, ok := p.CertifiedAppHash(); ok && attHeight == raw.Height-1 &&
		!bytes.Equal(raw.AppHash, appHash) {
		return fmt.Errorf("commonware: header app hash %X, certified app hash %X", raw.AppHash, appHash)
	}
	proposer := sha256.Sum256(h.Proposer[:])
	if !bytes.Equal(raw.ProposerAddress, proposer[:20]) {
		return fmt.Errorf("commonware: header proposer %X, certified proposer %X", raw.ProposerAddress, proposer[:20])
	}
	signed, err := SignedPower(raw.ChainID, p, commit, vals)
	if err != nil {
		return err
	}
	if !moreThan(signed, vals.TotalVotingPower(), 2, 3) {
		return fmt.Errorf("commonware: certificate has %d of %d voting power, need more than 2/3",
			signed, vals.TotalVotingPower())
	}
	return nil
}

// ErrNotEnoughTrust is returned (wrapped) when a non-adjacent header is not signed by more than 1/3
// of the trusted validator set: the caller should fall back to sequential verification.
var ErrNotEnoughTrust = errors.New("commonware: not enough trusted voting power signed")

// VerifyTransition checks the transition certificate in `next` (the first block of an epoch)
// against the previous epoch's validators and returns the new epoch's validator set.
func VerifyTransition(chainID string, next *Proof, prev *types.ValidatorSet) (*types.ValidatorSet, error) {
	t := next.Header.Transition
	if t == nil {
		return nil, errors.New("commonware: no transition certificate")
	}
	if t.Epoch != next.Epoch {
		return nil, fmt.Errorf("commonware: transition to epoch %d in a block of epoch %d", t.Epoch, next.Epoch)
	}
	payload := TransitionPayload(chainID, t)
	seen := make(map[[32]byte]bool)
	var power int64
	for _, ks := range t.Signatures {
		if seen[ks.Key] {
			return nil, errors.New("commonware: duplicate transition signature")
		}
		seen[ks.Key] = true
		pk := ed25519.PubKey(bytes.Clone(ks.Key[:]))
		_, val := prev.GetByAddress(pk.Address())
		if val == nil {
			return nil, fmt.Errorf("commonware: transition signer %X not in the previous epoch", pk.Address())
		}
		if !pk.VerifySignature(payload, ks.Sig[:]) {
			return nil, fmt.Errorf("commonware: invalid transition signature from %X", pk.Address())
		}
		power += val.VotingPower
	}
	if !moreThan(power, prev.TotalVotingPower(), 2, 3) {
		return nil, fmt.Errorf("commonware: transition has %d of %d voting power, need more than 2/3",
			power, prev.TotalVotingPower())
	}
	return t.ValidatorSet()
}
