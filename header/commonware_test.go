package header

import (
	"bytes"
	"encoding/binary"
	"errors"
	"os"
	"testing"

	"github.com/cometbft/cometbft/crypto/ed25519"
	core "github.com/cometbft/cometbft/types"
	"github.com/stretchr/testify/require"

	libhead "github.com/celestiaorg/go-header"

	"github.com/celestiaorg/celestia-node/header/commonware"
)

// commonwareFixture loads headers recorded from a commonware-abci devnet (abci-simplex +
// celestia-app v11, 4 validators, 20-block epochs) by core's TestCommonwareLive.
func commonwareFixture(t *testing.T) []*ExtendedHeader {
	data, err := os.ReadFile("commonware/testdata/devnet.bin")
	require.NoError(t, err)
	var out []*ExtendedHeader
	for len(data) > 0 {
		n, k := binary.Uvarint(data)
		require.Positive(t, k)
		data = data[k:]
		var eh ExtendedHeader
		require.NoError(t, eh.UnmarshalBinary(data[:n]))
		data = data[n:]
		out = append(out, &eh)
	}
	require.GreaterOrEqual(t, len(out), 45)
	return out
}

func clone(t *testing.T, eh *ExtendedHeader) *ExtendedHeader {
	raw, err := eh.MarshalBinary()
	require.NoError(t, err)
	var out ExtendedHeader
	require.NoError(t, out.UnmarshalBinary(raw))
	return &out
}

func TestCommonwareFixture(t *testing.T) {
	hs := commonwareFixture(t)
	transitions := 0
	for i, eh := range hs {
		require.NoError(t, eh.Validate(), "height %d", eh.Height())
		if i > 0 {
			require.NoError(t, hs[i-1].Verify(eh), "height %d", eh.Height())
		}
		p, err := commonware.ParseProof(eh.CommonwareProof)
		require.NoError(t, err)
		if p.Header.Transition != nil {
			transitions++
		}
	}
	require.GreaterOrEqual(t, transitions, 2)
	// Skipping verification across epochs.
	require.NoError(t, hs[0].Verify(hs[len(hs)-1]))
}

// A self-consistent header signed by a validator set the light client never trusted: Validate
// passes (it only checks consistency), Verify must not.
func TestCommonwareForgedValidatorSet(t *testing.T) {
	hs := commonwareFixture(t)
	trusted, real := hs[4], hs[5]
	p, err := commonware.ParseProof(real.CommonwareProof)
	require.NoError(t, err)

	forged := clone(t, real)
	payload := commonware.FinalizePayload(real.ChainID(), p.Epoch, p.View, p.ParentView, p.Digest())
	var vals []*core.Validator
	var keys []ed25519.PrivKey
	for i := 0; i < 4; i++ {
		k := ed25519.GenPrivKey()
		keys = append(keys, k)
		vals = append(vals, core.NewValidator(k.PubKey(), 100))
	}
	forged.ValidatorSet = core.NewValidatorSet(vals)
	forged.ValidatorsHash = forged.ValidatorSet.Hash()
	forged.Commit.Signatures = nil
	for _, v := range forged.ValidatorSet.Validators {
		for _, k := range keys {
			if bytes.Equal(k.PubKey().Address(), v.Address) {
				sig, err := k.Sign(payload)
				require.NoError(t, err)
				forged.Commit.Signatures = append(forged.Commit.Signatures, core.CommitSig{
					BlockIDFlag:      core.BlockIDFlagCommit,
					ValidatorAddress: v.Address,
					Timestamp:        real.Time(),
					Signature:        sig,
				})
			}
		}
	}
	require.NoError(t, forged.Validate(), "forged header is self-consistent")
	err = trusted.Verify(forged)
	require.Error(t, err)
	require.ErrorIs(t, err, ErrValidatorHashMismatch)

	// Skipping from further back: the forged set has none of the trusted power -> soft failure
	// in the same epoch is a hard validator-set mismatch; from another epoch, not enough trust.
	err = hs[0].Verify(forged)
	require.Error(t, err)
	var verr *libhead.VerifyError
	require.True(t, errors.As(err, &verr))
}

// A transition certificate must be signed by the previous epoch's validators.
func TestCommonwareForgedTransition(t *testing.T) {
	hs := commonwareFixture(t)
	var idx int
	for i, eh := range hs {
		p, err := commonware.ParseProof(eh.CommonwareProof)
		require.NoError(t, err)
		if p.Header.Transition != nil {
			idx = i
			break
		}
	}
	require.Positive(t, idx)
	p, err := commonware.ParseProof(hs[idx].CommonwareProof)
	require.NoError(t, err)
	vals, err := commonware.VerifyTransition(hs[idx].ChainID(), p, hs[idx-1].ValidatorSet)
	require.NoError(t, err)
	require.Equal(t, hs[idx].ValidatorsHash.Bytes(), vals.Hash())

	// Signatures by keys outside the previous epoch are rejected.
	k := ed25519.GenPrivKey()
	forged := *p.Header.Transition
	forged.Signatures = append([]commonware.KeySig(nil), forged.Signatures...)
	var ks commonware.KeySig
	copy(ks.Key[:], k.PubKey().Bytes())
	sig, err := k.Sign(commonware.TransitionPayload(hs[idx].ChainID(), &forged))
	require.NoError(t, err)
	copy(ks.Sig[:], sig)
	forged.Signatures = append(forged.Signatures, ks)
	fp := *p
	fp.Header.Transition = &forged
	_, err = commonware.VerifyTransition(hs[idx].ChainID(), &fp, hs[idx-1].ValidatorSet)
	require.Error(t, err)

	// Too few signatures.
	few := *p.Header.Transition
	few.Signatures = few.Signatures[:1]
	fp.Header.Transition = &few
	_, err = commonware.VerifyTransition(hs[idx].ChainID(), &fp, hs[idx-1].ValidatorSet)
	require.Error(t, err)
}

func TestCommonwareAppHash(t *testing.T) {
	hs := commonwareFixture(t)
	byHeight := map[int64]*ExtendedHeader{}
	for _, eh := range hs {
		byHeight[int64(eh.Height())] = eh
	}
	n := 0
	for _, eh := range hs {
		k, _, ok := eh.CommonwareAppHash()
		if !ok || byHeight[k+1] == nil {
			continue
		}
		target := byHeight[k+1]
		require.NoError(t, VerifyCommonwareAppHash(target, eh))
		forged := clone(t, target)
		forged.AppHash = bytes.Repeat([]byte{7}, 32)
		require.Error(t, VerifyCommonwareAppHash(forged, eh))
		if prev := byHeight[k]; prev != nil {
			require.Error(t, VerifyCommonwareAppHash(prev, eh), "wrong target height")
		}
		n++
	}
	require.Positive(t, n)
}

func TestCommonwareMixedHeadersRejected(t *testing.T) {
	hs := commonwareFixture(t)
	plain := clone(t, hs[6])
	plain.CommonwareProof = nil
	require.Error(t, plain.Validate(), "without the proof, Tendermint verification fails")
	require.Error(t, hs[5].Verify(plain))
}
