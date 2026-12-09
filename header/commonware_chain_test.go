package header

import (
	"encoding/binary"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/celestiaorg/celestia-node/header/commonware"
)

// chainProof builds a version-2 proof for `target`, certified by the finalization of `cert`, with
// the given light headers (certified block first).
func chainProof(cert *commonware.Proof, headers ...[]byte) []byte {
	b := []byte{commonware.ProofVersionChain}
	b = binary.BigEndian.AppendUint64(b, uint64(cert.HeightOffset))
	b = binary.BigEndian.AppendUint64(b, cert.Epoch)
	b = binary.BigEndian.AppendUint64(b, cert.View)
	b = binary.BigEndian.AppendUint64(b, cert.ParentView)
	b = binary.BigEndian.AppendUint32(b, uint32(len(headers)))
	for _, h := range headers {
		b = binary.BigEndian.AppendUint32(b, uint32(len(h)))
		b = append(b, h...)
	}
	return b
}

// A block finalized only through a descendant's certificate (simplex finalizes ancestors
// implicitly) is proven by the descendant's certificate plus the chain of light headers.
func TestCommonwareChainProof(t *testing.T) {
	hs := commonwareFixture(t)
	parse := func(eh *ExtendedHeader) *commonware.Proof {
		p, err := commonware.ParseProof(eh.CommonwareProof)
		require.NoError(t, err)
		return p
	}
	// Three consecutive blocks of one epoch, none the first of an epoch.
	i := 5
	for ; i+2 < len(hs); i++ {
		if parse(hs[i]).Epoch == parse(hs[i+2]).Epoch && parse(hs[i]).Header.Transition == nil {
			break
		}
	}
	p0, p1, p2 := parse(hs[i]), parse(hs[i+1]), parse(hs[i+2])

	build := func(cert *ExtendedHeader, proof []byte) *ExtendedHeader {
		eh := clone(t, hs[i])
		eh.Commit.Signatures = clone(t, cert).Commit.Signatures
		eh.CommonwareProof = proof
		return eh
	}
	// Certified by the child, and by the grandchild through two links.
	one := build(hs[i+1], chainProof(p1, p1.HeaderBytes, p0.HeaderBytes))
	require.NoError(t, one.Validate())
	two := build(hs[i+2], chainProof(p2, p2.HeaderBytes, p1.HeaderBytes, p0.HeaderBytes))
	require.NoError(t, two.Validate())
	// It chains with its neighbours like a directly certified header.
	require.NoError(t, hs[i-1].Verify(two))
	require.NoError(t, two.Verify(hs[i+1]))
	k, _, ok := two.CommonwareAppHash()
	require.True(t, ok)
	require.Equal(t, int64(two.Height())-1, k)

	// A missing link, the wrong order, or a certificate for another block are rejected.
	require.Error(t, build(hs[i+2], chainProof(p2, p2.HeaderBytes, p0.HeaderBytes)).Validate(), "missing link")
	require.Error(t, build(hs[i+1], chainProof(p1, p0.HeaderBytes, p1.HeaderBytes)).Validate(), "reversed")
	require.Error(t, build(hs[i+1], chainProof(p2, p1.HeaderBytes, p0.HeaderBytes)).Validate(), "wrong certificate")
	require.Error(t, build(hs[i+2], chainProof(p2, p2.HeaderBytes, p1.HeaderBytes)).Validate(), "proves another block")
	// A forged descendant: same chain bytes but the target's time changed is caught by the link.
	forged := append([]byte{}, p0.HeaderBytes...)
	forged[1+32+8+7] ^= 1 // timestamp byte
	require.Error(t, build(hs[i+1], chainProof(p1, p1.HeaderBytes, forged)).Validate(), "forged target")
}
