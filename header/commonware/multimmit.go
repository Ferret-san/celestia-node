package commonware

// Multimmit (abci-multimmit) light proofs.
//
// A Multimmit chain has no proposer per block: every validator runs a producer chain, and a
// leader's L-QC (n - f votes) finalizes a prefix of every producer chain. ABCI blocks are sealed
// from finalized producer blocks by every node, so nothing in consensus signs an ABCI block
// directly. Instead producers attest executed ABCI blocks (block hash, parent, time, data root, app
// hash) in their producer blocks; validators check attestations against their own execution
// before voting. A proof shows that a producer block attesting the header is final:
//
//	kind u8 (2) | version u8 (1) | epoch u64 | view u64 | chain u32 | k u32 | len, vote namespace
//	| len, leader block | n u32 | n x (consensus key [32], len, vote body, signature [64])
//	| m u32 | m x (len, producer header)    -- F (block k of the leader's proposal) down to A
//	| len, A's light body | entry u32         -- index of the header's attestation
//	| transition: 0 | 1 len, certificate     (reserved)
//
// Block k of a proposal is the anchor (k = 0) or payload k-1; k must not exceed the position any
// vote gives the chain, so it lies on the prefix the leader's finality fixes. A is an ancestor of
// F (header chain by parent digests), so A is final too.

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"time"

	"github.com/cometbft/cometbft/crypto/ed25519"
	"github.com/cometbft/cometbft/types"
)

const (
	MultimmitProofKind    = 2
	MultimmitProofVersion = 1

	multimmitBodyNamespace = "_COMMONWARE_ABCI_MULTIMMIT_BODY"
	multimmitBodyVersion   = 1
	voteSuffix             = "_VOTE"
	maxVotes               = 1 << 12
	maxHeaders             = 4096
	maxChains              = 1 << 12
)

// MultimmitVote is one L-QC voter's signed vote body.
type MultimmitVote struct {
	Key       [32]byte
	Body      []byte
	Signature [64]byte
	// Parsed body.
	Epoch, View uint64
	Leader      [32]byte
	Positions   []uint64
}

// ChainProposal is a leader's proposal for one producer chain: the anchor block and the digests of
// the blocks extending it.
type ChainProposal struct {
	Anchor   [32]byte
	Payloads [][32]byte
}

// LeaderBlock is the part of a Multimmit leader block light clients use.
type LeaderBlock struct {
	Epoch, View uint64
	Proposals   []ChainProposal
}

// ProducerHeader is a Multimmit transaction-block header.
type ProducerHeader struct {
	Epoch, Chain, Height uint64
	Parent, BodyDigest   [32]byte
	Digest               [32]byte
}

// MultimmitProof is a decoded Multimmit light proof.
type MultimmitProof struct {
	Epoch, View   uint64
	Chain, K      uint32
	VoteNamespace []byte
	LeaderBytes   []byte
	Leader        LeaderBlock
	Votes         []MultimmitVote
	Headers       []ProducerHeader // F first, A last
	LightBody     []byte
	Entry         Attested
	Transition    []byte
}

// Attested is a producer's attestation of one executed ABCI block.
type Attested struct {
	Height     int64
	BlockHash  [32]byte
	ParentHash [32]byte
	TimeMs     uint64
	SquareSize uint64
	DataRoot   []byte
	// AppHash is the state before the block (the CometBFT header's AppHash).
	AppHash []byte
}

// IsMultimmitProof tells Multimmit proofs from simplex ones by their first byte.
func IsMultimmitProof(b []byte) bool { return len(b) > 0 && b[0] == MultimmitProofKind }

func (r *reader) leb() uint64 { return r.uvarint() }

func (r *reader) digest32() (d [32]byte) {
	copy(d[:], r.take(32))
	return d
}

func parseLeader(b []byte) (*LeaderBlock, error) {
	r := &reader{b: b}
	l := &LeaderBlock{Epoch: r.leb(), View: r.leb()}
	r.take(32) // parent certificate id
	r.take(32) // history
	n := r.leb()
	if r.err == nil && n > maxChains {
		return nil, errors.New("multimmit: too many chains")
	}
	for i := uint64(0); i < n && r.err == nil; i++ {
		var p ChainProposal
		switch r.u8() {
		case 0: // Tip(BlockRef{chain, height, digest})
			r.leb()
			r.leb()
			p.Anchor = r.digest32()
		case 1: // Certificate(DaCertificate{header, signers bitmap, signatures})
			start := r.b
			hr := &reader{b: start}
			hr.leb()
			hr.leb()
			hr.leb()
			hr.take(64)
			if hr.err != nil {
				return nil, hr.err
			}
			hlen := len(start) - len(hr.b)
			p.Anchor = sha256.Sum256(r.take(hlen))
			bits := r.u64()
			if r.err == nil && bits > maxChains*8 {
				return nil, errors.New("multimmit: bitmap too long")
			}
			r.take(int((bits + 7) / 8))
			sigs := r.leb()
			if r.err == nil && sigs > maxVotes {
				return nil, errors.New("multimmit: too many DA signatures")
			}
			r.take(int(sigs) * 64)
		default:
			return nil, errors.New("multimmit: bad anchor tag")
		}
		m := r.leb()
		if r.err == nil && m > maxHeaders {
			return nil, errors.New("multimmit: proposal too long")
		}
		for j := uint64(0); j < m && r.err == nil; j++ {
			p.Payloads = append(p.Payloads, r.digest32())
		}
		l.Proposals = append(l.Proposals, p)
	}
	if err := r.done(); err != nil {
		return nil, fmt.Errorf("multimmit: leader block: %w", err)
	}
	return l, nil
}

func parseVoteBody(v *MultimmitVote, chains int) error {
	r := &reader{b: v.Body}
	v.Epoch, v.View = r.leb(), r.leb()
	v.Leader = r.digest32()
	n := r.leb()
	if r.err == nil && n != uint64(chains) {
		return errors.New("multimmit: vote does not cover every chain")
	}
	for i := uint64(0); i < n && r.err == nil; i++ {
		v.Positions = append(v.Positions, r.leb())
	}
	e := r.leb()
	if r.err == nil && e != uint64(chains) {
		return errors.New("multimmit: vote extensions do not cover every chain")
	}
	for i := uint64(0); i < e && r.err == nil; i++ {
		m := r.leb()
		if r.err == nil && m > maxHeaders {
			return errors.New("multimmit: extension too long")
		}
		r.take(int(m) * 32)
	}
	if err := r.done(); err != nil {
		return fmt.Errorf("multimmit: vote body: %w", err)
	}
	return nil
}

func parseProducerHeader(b []byte) (ProducerHeader, error) {
	r := &reader{b: b}
	h := ProducerHeader{Epoch: r.leb(), Chain: r.leb(), Height: r.leb(), Parent: r.digest32(), BodyDigest: r.digest32()}
	if err := r.done(); err != nil {
		return h, fmt.Errorf("multimmit: producer header: %w", err)
	}
	h.Digest = sha256.Sum256(b)
	return h, nil
}

// parseAttestation reads entry `index` of a light body.
func parseAttestation(body []byte, index uint32) (Attested, error) {
	var a Attested
	r := &reader{b: body}
	if ns := r.take(len(multimmitBodyNamespace)); r.err == nil && string(ns) != multimmitBodyNamespace {
		return a, errors.New("multimmit: not a light body")
	}
	if v := r.u8(); r.err == nil && v != multimmitBodyVersion {
		return a, fmt.Errorf("multimmit: light body version %d", v)
	}
	r.take(8 + 32 + 32)
	n := r.u32()
	if r.err == nil && index >= n {
		return a, errors.New("multimmit: attestation index out of range")
	}
	for i := uint32(0); i < n && r.err == nil; i++ {
		e := Attested{
			Height:     int64(r.u64()),
			BlockHash:  r.digest32(),
			ParentHash: r.digest32(),
			TimeMs:     r.u64(),
			SquareSize: r.u64(),
		}
		e.DataRoot = r.bytes(64)
		e.AppHash = r.bytes(64)
		if i == index {
			a = e
		}
	}
	if err := r.done(); err != nil {
		return a, fmt.Errorf("multimmit: light body: %w", err)
	}
	return a, nil
}

// ParseMultimmitProof decodes a Multimmit proof.
func ParseMultimmitProof(b []byte) (*MultimmitProof, error) {
	r := &reader{b: b}
	if k := r.u8(); r.err == nil && k != MultimmitProofKind {
		return nil, errors.New("multimmit: not a Multimmit proof")
	}
	if v := r.u8(); r.err == nil && v != MultimmitProofVersion {
		return nil, fmt.Errorf("multimmit: unsupported proof version %d", v)
	}
	p := &MultimmitProof{Epoch: r.u64(), View: r.u64(), Chain: r.u32(), K: r.u32()}
	p.VoteNamespace = r.bytes(256)
	p.LeaderBytes = r.bytes(1 << 24)
	n := r.u32()
	if r.err == nil && n > maxVotes {
		return nil, errors.New("multimmit: too many votes")
	}
	for i := uint32(0); i < n && r.err == nil; i++ {
		var v MultimmitVote
		v.Key = r.digest32()
		v.Body = r.bytes(1 << 20)
		copy(v.Signature[:], r.take(64))
		p.Votes = append(p.Votes, v)
	}
	m := r.u32()
	if r.err == nil && (m == 0 || m > maxHeaders) {
		return nil, errors.New("multimmit: bad header chain length")
	}
	var raw [][]byte
	for i := uint32(0); i < m && r.err == nil; i++ {
		raw = append(raw, r.bytes(1024))
	}
	p.LightBody = r.bytes(1 << 16)
	entry := r.u32()
	switch r.u8() {
	case 0:
	case 1:
		p.Transition = r.bytes(1 << 20)
	default:
		r.err = errors.New("multimmit: bad transition flag")
	}
	if err := r.done(); err != nil {
		return nil, err
	}
	leader, err := parseLeader(p.LeaderBytes)
	if err != nil {
		return nil, err
	}
	p.Leader = *leader
	for i := range p.Votes {
		if err := parseVoteBody(&p.Votes[i], len(leader.Proposals)); err != nil {
			return nil, err
		}
	}
	for _, h := range raw {
		ph, err := parseProducerHeader(h)
		if err != nil {
			return nil, err
		}
		p.Headers = append(p.Headers, ph)
	}
	if p.Entry, err = parseAttestation(p.LightBody, entry); err != nil {
		return nil, err
	}
	return p, nil
}

// MultimmitQuorum is the number of votes an L-QC needs in a committee of n: n - f, f = (n-1)/5.
func MultimmitQuorum(n int) int { return n - (n-1)/5 }

// VotePayload is what a voter's ed25519 key signs.
func VotePayload(namespace, body []byte) []byte { return signedPayload(namespace, body) }

// MultimmitVoters verifies the proof's votes against `vals` and returns the distinct members whose
// valid votes are for the proof's leader. A vote from a member with a bad signature is an error.
func MultimmitVoters(p *MultimmitProof, vals *types.ValidatorSet) (map[string]bool, error) {
	if !bytes.HasSuffix(p.VoteNamespace, []byte(voteSuffix)) {
		return nil, errors.New("multimmit: not a vote namespace")
	}
	leaderDigest := sha256.Sum256(p.LeaderBytes)
	voters := make(map[string]bool)
	for i, v := range p.Votes {
		pk := ed25519.PubKey(bytes.Clone(v.Key[:]))
		_, val := vals.GetByAddress(pk.Address())
		if val == nil {
			continue
		}
		if voters[string(pk.Address())] {
			return nil, fmt.Errorf("multimmit: duplicate vote from %X", pk.Address())
		}
		if v.Epoch != p.Leader.Epoch || v.View != p.Leader.View || v.Leader != leaderDigest {
			return nil, fmt.Errorf("multimmit: vote #%d is not for the proof's leader", i)
		}
		if !pk.VerifySignature(VotePayload(p.VoteNamespace, v.Body), v.Signature[:]) {
			return nil, fmt.Errorf("multimmit: invalid vote signature #%d from %X", i, pk.Address())
		}
		voters[string(pk.Address())] = true
	}
	return voters, nil
}

// VerifyMultimmitHeader checks that `raw` and `commit` describe an ABCI block attested by a
// producer block that `vals` (the L-QC epoch's committee, equal votes) finalized.
func VerifyMultimmitHeader(raw *types.Header, commit *types.Commit, vals *types.ValidatorSet, proof []byte) error {
	p, err := ParseMultimmitProof(proof)
	if err != nil {
		return err
	}
	if p.Leader.Epoch != p.Epoch || p.Leader.View != p.View {
		return errors.New("multimmit: leader round does not match the proof")
	}
	voters, err := MultimmitVoters(p, vals)
	if err != nil {
		return err
	}
	if len(voters) < MultimmitQuorum(vals.Size()) {
		return fmt.Errorf("multimmit: %d of %d validators voted, need %d", len(voters), vals.Size(),
			MultimmitQuorum(vals.Size()))
	}
	// Block k of the proposal is at or below every counted voter's position.
	if int(p.Chain) >= len(p.Leader.Proposals) {
		return errors.New("multimmit: chain out of range")
	}
	proposal := p.Leader.Proposals[p.Chain]
	leaderDigest := sha256.Sum256(p.LeaderBytes)
	for _, v := range p.Votes {
		pk := ed25519.PubKey(bytes.Clone(v.Key[:]))
		if voters[string(pk.Address())] && v.Leader == leaderDigest && uint64(p.K) > v.Positions[p.Chain] {
			return fmt.Errorf("multimmit: block %d of the proposal is above a vote's position", p.K)
		}
	}
	if int(p.K) > len(proposal.Payloads) {
		return errors.New("multimmit: k beyond the proposal")
	}
	final := proposal.Anchor
	if p.K > 0 {
		final = proposal.Payloads[p.K-1]
	}
	// F down to A by parent digests, on the proof's chain and epoch.
	if p.Headers[0].Digest != final {
		return errors.New("multimmit: header chain does not start at the final block")
	}
	for i, h := range p.Headers {
		if h.Chain != uint64(p.Chain) || h.Epoch != p.Epoch {
			return errors.New("multimmit: header from another chain or epoch")
		}
		if i > 0 && (p.Headers[i-1].Parent != h.Digest || p.Headers[i-1].Height != h.Height+1) {
			return fmt.Errorf("multimmit: broken header chain at %d", i)
		}
	}
	attester := p.Headers[len(p.Headers)-1]
	if attester.BodyDigest != sha256.Sum256(p.LightBody) {
		return errors.New("multimmit: light body does not match the attesting block")
	}
	// The attestation matches the Tendermint-shaped header.
	e := p.Entry
	if e.Height != raw.Height || commit.Height != raw.Height {
		return fmt.Errorf("multimmit: attestation is for height %d, header %d", e.Height, raw.Height)
	}
	if !bytes.Equal(commit.BlockID.Hash, e.BlockHash[:]) {
		return fmt.Errorf("multimmit: commit is for block %X, attested %X", commit.BlockID.Hash, e.BlockHash)
	}
	if e.ParentHash != ([32]byte{}) && !bytes.Equal(raw.LastBlockID.Hash, e.ParentHash[:]) {
		return fmt.Errorf("multimmit: header parent %X, attested %X", raw.LastBlockID.Hash, e.ParentHash)
	}
	if want := time.UnixMilli(int64(e.TimeMs)).UTC(); !raw.Time.Equal(want) {
		return fmt.Errorf("multimmit: header time %v, attested %v", raw.Time, want)
	}
	if !bytes.Equal(raw.DataHash, e.DataRoot) {
		return fmt.Errorf("multimmit: header data hash %X, attested %X", raw.DataHash, e.DataRoot)
	}
	if !bytes.Equal(raw.AppHash, e.AppHash) {
		return fmt.Errorf("multimmit: header app hash %X, attested %X", raw.AppHash, e.AppHash)
	}
	return nil
}

// MultimmitTrustedVoters counts the proof's valid voters that belong to `trusted`.
func MultimmitTrustedVoters(proof []byte, trusted *types.ValidatorSet) (int, error) {
	p, err := ParseMultimmitProof(proof)
	if err != nil {
		return 0, err
	}
	voters, err := MultimmitVoters(p, trusted)
	return len(voters), err
}
