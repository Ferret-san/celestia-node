package header

import (
	"bytes"
	"errors"
	"fmt"

	core "github.com/cometbft/cometbft/types"

	libhead "github.com/celestiaorg/go-header"

	"github.com/celestiaorg/celestia-node/header/commonware"
)

// CommonwareAppHash returns the state root this header's block certifies: the app hash after
// executing `height` (see commonware.Proof.CertifiedAppHash). Only meaningful for a verified header.
func (eh *ExtendedHeader) CommonwareAppHash() (height int64, appHash []byte, ok bool) {
	if len(eh.CommonwareProof) == 0 {
		return 0, nil, false
	}
	p, err := commonware.ParseProof(eh.CommonwareProof)
	if err != nil {
		return 0, nil, false
	}
	return p.CertifiedAppHash()
}

// VerifyCommonwareAppHash checks `target`'s AppHash (the state after target.Height()-1) against the
// attestation of a verified header `attester` that certifies that height.
func VerifyCommonwareAppHash(target, attester *ExtendedHeader) error {
	height, appHash, ok := attester.CommonwareAppHash()
	if !ok {
		return fmt.Errorf("commonware: header %d carries no attestation", attester.Height())
	}
	if height != int64(target.Height())-1 {
		return fmt.Errorf("commonware: header %d attests height %d, not %d", attester.Height(), height,
			int64(target.Height())-1)
	}
	if !bytes.Equal(target.AppHash, appHash) {
		return fmt.Errorf("commonware: header %d app hash %X, certified %X", target.Height(), target.AppHash, appHash)
	}
	return nil
}

// verifyMultimmit is Verify for Multimmit headers. The validator set is the committee of the
// epoch whose L-QC certifies the header; it is fixed within an epoch:
//   - same epoch: the untrusted L-QC must have n - f votes of the trusted committee;
//   - another epoch: more than 1/3 of the trusted committee must be among the untrusted L-QC's
//     voters (Tendermint's trusting rule, by count since Multimmit votes are equal), a soft
//     failure otherwise. Validate already checked n - f votes of the untrusted committee.
func (eh *ExtendedHeader) verifyMultimmit(untrst *ExtendedHeader) error {
	verr := func(err error) error { return &libhead.VerifyError{Reason: err} }
	tp, err := commonware.ParseMultimmitProof(eh.CommonwareProof)
	if err != nil {
		return verr(err)
	}
	up, err := commonware.ParseMultimmitProof(untrst.CommonwareProof)
	if err != nil {
		return verr(err)
	}
	if eh.Height()+1 == untrst.Height() && !bytes.Equal(untrst.LastHeader(), eh.Hash()) {
		return verr(fmt.Errorf("%w: expected (%X), but got (%X)", ErrLastHeaderHashMismatch, eh.Hash(), untrst.LastHeader()))
	}
	voters, err := commonware.MultimmitVoters(up, eh.ValidatorSet)
	if err != nil {
		return verr(err)
	}
	if up.Epoch == tp.Epoch {
		if !bytes.Equal(untrst.ValidatorsHash, eh.ValidatorsHash) {
			return verr(fmt.Errorf("%w: committee changed within epoch %d", ErrValidatorHashMismatch, up.Epoch))
		}
		if len(voters) < commonware.MultimmitQuorum(eh.ValidatorSet.Size()) {
			return verr(fmt.Errorf("multimmit: %d trusted voters, need %d", len(voters),
				commonware.MultimmitQuorum(eh.ValidatorSet.Size())))
		}
		return nil
	}
	if 3*len(voters) <= eh.ValidatorSet.Size() {
		return &libhead.VerifyError{
			Reason:      fmt.Errorf("%w: %d of %d", commonware.ErrNotEnoughTrust, len(voters), eh.ValidatorSet.Size()),
			SoftFailure: true,
		}
	}
	return nil
}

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
	if mt, mu := commonware.IsMultimmitProof(eh.CommonwareProof), commonware.IsMultimmitProof(untrst.CommonwareProof); mt || mu {
		if !mt || !mu {
			return verr(errors.New("commonware: mixing simplex and Multimmit headers"))
		}
		return eh.verifyMultimmit(untrst)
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
