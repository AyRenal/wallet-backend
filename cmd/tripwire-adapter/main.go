// tripwire-adapter is a verification probe for stellar-tripwire's replay harness. See the
// current-main variant of this file (branch tripwire-adapter) for the full explanation;
// this is that same file checked out against 764a4f5bcbff5abb0949d93da37f769063013ea0,
// the commit immediately before PR #734 ("feat: detect trustlines created via SAC `trust`
// invocations") -- i.e. before wallet-backend#731 was fixed. PR #729 (the #716 fix) has
// already landed by this commit, so types.StateChange.SignerAccountID is back to being a
// types.NullSignerKeyBytea and signerKeyStorable checks storability through
// SignerKeyBytea.Value(), same as the current-main variant. What's missing at this commit
// is SACEventsProcessor.processCreatedTrustlines itself, so the real processors never
// produce a Trustline/Add StateChange here -- trustlineCreatedAccounts stays empty and
// trustlineAssetObservations's candidates are filtered out, reproducing the drop.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/stellar/go-stellar-sdk/ingest"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/stellar/wallet-backend/internal/indexer/processors"
	contract_processors "github.com/stellar/wallet-backend/internal/indexer/processors/contracts"
	"github.com/stellar/wallet-backend/internal/indexer/types"
)

type manifest struct {
	Entries []struct {
		ID   string `json:"id"`
		File string `json:"file"`
	} `json:"entries"`
}

type observation map[string]any

func emit(v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	os.Stdout.Write(b)
	os.Stdout.Write([]byte("\n"))
}

func gitShortSHA() string {
	exe, err := os.Executable()
	if err != nil {
		return "unknown"
	}
	cmd := exec.Command("git", "rev-parse", "--short", "HEAD")
	cmd.Dir = filepath.Dir(exe)
	out, err := cmd.Output()
	if err != nil {
		return "unknown"
	}
	return strings.TrimSpace(string(out))
}

func main() {
	if len(os.Args) < 2 {
		fmt.Fprintln(os.Stderr, "usage: tripwire-adapter <corpus-dir>")
		os.Exit(2)
	}
	corpusDir := os.Args[len(os.Args)-1]

	emit(map[string]string{"indexer": "wallet-backend", "version": gitShortSHA()})

	manifestBytes, err := os.ReadFile(filepath.Join(corpusDir, "manifest.json"))
	if err != nil {
		fmt.Fprintln(os.Stderr, "reading manifest.json:", err)
		os.Exit(1)
	}
	var m manifest
	if err := json.Unmarshal(manifestBytes, &m); err != nil {
		fmt.Fprintln(os.Stderr, "parsing manifest.json:", err)
		os.Exit(1)
	}

	passphrase := network.TestNetworkPassphrase
	effectsProc := processors.NewEffectsProcessor(passphrase, nil)
	sacProc := contract_processors.NewSACEventsProcessor(passphrase, nil)

	for _, e := range m.Entries {
		raw, err := os.ReadFile(filepath.Join(corpusDir, e.File))
		if err != nil {
			fmt.Fprintln(os.Stderr, e.ID, "reading entry:", err)
			continue
		}

		observations, err := processLedger(effectsProc, sacProc, raw)
		if err != nil {
			fmt.Fprintln(os.Stderr, e.ID, "processing ledger:", err)
			continue
		}

		emit(map[string]any{"ledger": e.ID, "observations": observations})
	}
}

func processLedger(effectsProc *processors.EffectsProcessor, sacProc *contract_processors.SACEventsProcessor, raw []byte) ([]observation, error) {
	var lcm xdr.LedgerCloseMeta
	if err := xdr.SafeUnmarshal(raw, &lcm); err != nil {
		return nil, fmt.Errorf("decoding LedgerCloseMeta: %w", err)
	}

	envelopes := lcm.TransactionEnvelopes()
	n := lcm.CountTransactions()
	if len(envelopes) != n {
		return nil, fmt.Errorf("tx-set holds %d envelopes but TxProcessing holds %d; this probe only pairs them positionally, which requires exactly one transaction per ledger", len(envelopes), n)
	}

	observations := []observation{}

	for i := 0; i < n; i++ {
		tx := ingest.LedgerTransaction{
			Index:         uint32(i + 1),
			Envelope:      envelopes[i],
			Result:        lcm.TransactionResultPair(i),
			UnsafeMeta:    lcm.TxApplyProcessing(i),
			FeeChanges:    lcm.FeeProcessing(i),
			LedgerVersion: uint32(lcm.LedgerHeaderHistoryEntry().Header.LedgerVersion),
			Ledger:        lcm,
		}

		for opIndex := uint32(0); opIndex < tx.OperationCount(); opIndex++ {
			op, ok := tx.GetOperation(opIndex)
			if !ok {
				continue
			}
			opWrapper := &processors.TransactionOperationWrapper{
				Index:          opIndex,
				Transaction:    tx,
				Operation:      op,
				LedgerSequence: tx.Ledger.LedgerSequence(),
				LedgerClosed:   tx.Ledger.ClosedAt(),
			}

			realStateChanges := processOperationWithBothProcessors(effectsProc, sacProc, opWrapper)

			trustlineCreatedAccounts := map[string]bool{}
			for _, sc := range realStateChanges {
				if obs := stateChangeToObservation(sc); obs != nil {
					observations = append(observations, obs)
				}
				if sc.StateChangeCategory == types.StateChangeCategoryTrustline && sc.StateChangeReason == types.StateChangeReasonAdd {
					trustlineCreatedAccounts[string(sc.AccountID)] = true
				}
			}

			for _, obs := range trustlineAssetObservations(opWrapper) {
				if trustlineCreatedAccounts[obs["account_id"].(string)] {
					observations = append(observations, obs)
				}
			}
		}
	}
	return observations, nil
}

func processOperationWithBothProcessors(effectsProc *processors.EffectsProcessor, sacProc *contract_processors.SACEventsProcessor, opWrapper *processors.TransactionOperationWrapper) []types.StateChange {
	ctx := context.Background()
	var all []types.StateChange

	if sc, err := effectsProc.ProcessOperation(ctx, opWrapper); err == nil {
		all = append(all, sc...)
	}
	if sc, err := sacProc.ProcessOperation(ctx, opWrapper); err == nil {
		all = append(all, sc...)
	}
	return all
}

func stateChangeToObservation(sc types.StateChange) observation {
	switch {
	case sc.StateChangeCategory == types.StateChangeCategorySigner && sc.StateChangeReason == types.StateChangeReasonAdd:
		if !sc.SignerAccountID.Valid {
			return nil
		}
		// PR #729 (the #716 fix) has already landed by this commit, so
		// signer_account_id is back to being a types.NullSignerKeyBytea.
		signerKey := string(sc.SignerAccountID.SignerKeyBytea)
		if !signerKeyStorable(signerKey) {
			return nil
		}
		return observation{
			"kind":       "signer_added",
			"account_id": string(sc.AccountID),
			"signer_key": signerKey,
		}

	case sc.StateChangeCategory == types.StateChangeCategoryTrustline && sc.StateChangeReason == types.StateChangeReasonAdd:
		return nil

	default:
		return nil
	}
}

func trustlineAssetObservations(opWrapper *processors.TransactionOperationWrapper) []observation {
	changes, err := opWrapper.Transaction.GetOperationChanges(opWrapper.Index)
	if err != nil {
		return nil
	}

	var created []observation
	for _, change := range changes {
		if change.Type != xdr.LedgerEntryTypeTrustline || change.Pre != nil || change.Post == nil {
			continue
		}
		trustline := change.Post.Data.MustTrustLine()
		asset, ok := canonicalTrustlineAsset(trustline.Asset)
		if !ok {
			continue
		}
		created = append(created, observation{
			"kind":       "trustline_created",
			"account_id": trustline.AccountId.Address(),
			"asset":      asset,
		})
	}
	return created
}

func canonicalTrustlineAsset(a xdr.TrustLineAsset) (string, bool) {
	switch a.Type {
	case xdr.AssetTypeAssetTypeCreditAlphanum4:
		alpha := a.MustAlphaNum4()
		code := strings.TrimRight(string(alpha.AssetCode[:]), "\x00")
		return fmt.Sprintf("%s:%s", code, alpha.Issuer.Address()), true
	case xdr.AssetTypeAssetTypeCreditAlphanum12:
		alpha := a.MustAlphaNum12()
		code := strings.TrimRight(string(alpha.AssetCode[:]), "\x00")
		return fmt.Sprintf("%s:%s", code, alpha.Issuer.Address()), true
	default:
		return "", false
	}
}

// signerKeyStorable checks storability through types.SignerKeyBytea, which already
// supports CAP-40 signed-payload (P...) keys at this commit -- the signer observation is
// expected to pass here; it's processCreatedTrustlines that's still missing.
func signerKeyStorable(signerKey string) bool {
	_, err := types.SignerKeyBytea(signerKey).Value()
	return err == nil
}
