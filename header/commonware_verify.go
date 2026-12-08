package header

import (
	"bytes"
	"errors"
	"fmt"

	core "github.com/cometbft/cometbft/types"

	libhead "github.com/celestiaorg/go-header"

	"github.com/celestiaorg/celestia-node/header/commonware"
)

// verifyCommonware is Verify for chains finalized by Commonware simplex (see header/commonware).
// Validator sets are fixed within an epoch and change only through transition certificates signed
// by the previous epoch's validators, so NextValidatorsHash (not certified) is never trusted:
//   - same epoch: the untrusted certificate must have > 2/3 of the trusted set;
//   - next epoch, first block: its transition certificate must have > 2/3 of the trusted set and
//     certify the untrusted validator set, which must have > 2/3 on the untrusted certificate;
//   - otherwise (skipping): > 1/3 of the trusted set must have signed (Tendermint's trusting rule),
//     a soft failure if not.
func (eh *ExtendedHeader) verifyCommonware(untrst *ExtendedHeader) error {
	verr := func(err error) error { return &libhead.VerifyError{Reason: err} }
	if len(eh.CommonwareProof) == 0 || len(untrst.CommonwareProof) == 0 {
		return verr(errors.New("commonware: mixing Commonware and Tendermint headers"))
	}
	if eh.ChainID() != untrst.ChainID() {
		return verr(fmt.Errorf("commonware: chain %q, expected %q", untrst.ChainID(), eh.ChainID()))
	}
	if untrst.Height() <= eh.Height() {
		return verr(fmt.Errorf("commonware: height %d is not above trusted %d", untrst.Height(), eh.Height()))
	}
	tp, err := commonware.ParseProof(eh.CommonwareProof)
	if err != nil {
		return verr(err)
	}
	up, err := commonware.ParseProof(untrst.CommonwareProof)
	if err != nil {
		return verr(err)
	}
	if tp.HeightOffset != up.HeightOffset {
		return verr(errors.New("commonware: height offset changed"))
	}
	if eh.Height()+1 == untrst.Height() && !bytes.Equal(untrst.LastHeader(), eh.Hash()) {
		return verr(fmt.Errorf("%w: expected (%X), but got (%X)", ErrLastHeaderHashMismatch, eh.Hash(), untrst.LastHeader()))
	}
	quorum := func(vals *core.ValidatorSet) error {
		signed, err := commonware.SignedPower(eh.ChainID(), up, untrst.Commit, vals)
		if err != nil {
			return err
		}
		if 3*signed <= 2*vals.TotalVotingPower() {
			return fmt.Errorf("commonware: %d of %d voting power signed, need more than 2/3", signed, vals.TotalVotingPower())
		}
		return nil
	}
	switch {
	case up.Epoch < tp.Epoch:
		return verr(fmt.Errorf("commonware: epoch %d is before trusted epoch %d", up.Epoch, tp.Epoch))
	case up.Epoch == tp.Epoch:
		if !bytes.Equal(untrst.ValidatorsHash, eh.ValidatorsHash) {
			return verr(fmt.Errorf("%w: validator set changed within epoch %d", ErrValidatorHashMismatch, up.Epoch))
		}
		if err := quorum(eh.ValidatorSet); err != nil {
			return verr(err)
		}
		return nil
	case up.Epoch == tp.Epoch+1 && up.Header.Transition != nil:
		next, err := commonware.VerifyTransition(eh.ChainID(), up, eh.ValidatorSet)
		if err != nil {
			return verr(err)
		}
		if !bytes.Equal(next.Hash(), untrst.ValidatorsHash) {
			return verr(fmt.Errorf("%w: transition certifies %X, header has %X", ErrValidatorHashMismatch, next.Hash(), untrst.ValidatorsHash))
		}
		if err := quorum(next); err != nil {
			return verr(err)
		}
		return nil
	default:
		signed, err := commonware.SignedPower(eh.ChainID(), up, untrst.Commit, eh.ValidatorSet)
		if err != nil {
			return verr(err)
		}
		if 3*signed <= eh.ValidatorSet.TotalVotingPower() {
			return &libhead.VerifyError{
				Reason:      fmt.Errorf("%w: %d of %d", commonware.ErrNotEnoughTrust, signed, eh.ValidatorSet.TotalVotingPower()),
				SoftFailure: true,
			}
		}
		return nil
	}
}
