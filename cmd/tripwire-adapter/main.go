// tripwire-adapter is a verification probe for stellar-tripwire's replay harness
// (https://github.com/Protocol-Nok/stellar-tripwire, docs/replay-protocol.md). It is not
// part of wallet-backend's own pipeline: it calls wallet-backend's real, unmodified
// per-operation processors (EffectsProcessor for classic signer/trustline effects,
// SACEventsProcessor for trustline creation via a Soroban SAC call) directly against a
// decoded LedgerCloseMeta, with no database, so the replay corpus's expectations can be
// checked against wallet-backend's actual ingestion logic instead of a hand-rolled
// reimplementation of it.
//
// This probe does NOT use ingest.NewLedgerTransactionReaderFromLedgerCloseMeta: that
// reader matches each TxProcessing entry to its envelope by re-hashing the envelope
// (network.HashTransactionInEnvelope) and looking up the result by that hash in
// TxProcessing's own recorded transaction_hash. tripwire's synthetic replay ledgers
// deliberately leave transaction_hash as all-zero ("not a real transaction hash; nothing
// here checks it" -- crates/tripwire-replay/src/entries.rs), which breaks that lookup.
// Every corpus entry as of this writing has exactly one transaction, so this probe
// instead pairs TransactionEnvelopes()[i] with TxProcessing[i] positionally and skips the
// hash matching entirely. See docs/wallet-backend-validation.md for why, and note this
// would need real hash-sorted pairing (like the real reader does) for a multi-transaction
// ledger, which this probe does not support.
//
// Transaction participants (transaction_participant observations) are different: they
// come from wallet-backend's whole real ledger pipeline, indexer.ProcessLedger, which
// pairs envelopes with meta by hash exactly as live ingestion does. That only works for a
// corpus entry with a real transaction hash, so those observations are reported only for
// ledgers ProcessLedger accepts; see transactionParticipantObservations.
//
// See docs/wallet-backend-validation.md in the stellar-tripwire repo for why this exists
// and what running it proved.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/alitto/pond/v2"
	"github.com/stellar/go-stellar-sdk/ingest"
	"github.com/stellar/go-stellar-sdk/network"
	"github.com/stellar/go-stellar-sdk/xdr"

	"github.com/stellar/wallet-backend/internal/indexer"
	"github.com/stellar/wallet-backend/internal/indexer/processors"
	contract_processors "github.com/stellar/wallet-backend/internal/indexer/processors/contracts"
	"github.com/stellar/wallet-backend/internal/indexer/types"
)

// manifest.json's shape, trimmed to the fields this adapter needs.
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
		// go run / a binary copied out of the repo: fall back to the repo this was built
		// from, which is this source file's own directory at build time -- irrelevant at
		// runtime, so just report unknown rather than guess.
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
			// A ledger this adapter can't process at all: report nothing for it, per
			// docs/replay-protocol.md ("a crash is a result"). The harness then treats
			// it as "missing" for every observation it expected.
			fmt.Fprintln(os.Stderr, e.ID, "processing ledger:", err)
			continue
		}

		participants, err := transactionParticipantObservations(raw)
		if err != nil {
			// Not a crash of wallet-backend's processors: the synthetic entries' zeroed
			// transaction hashes can't go through the hash-matching pipeline at all. Their
			// other observations still stand; this ledger just reports no participants.
			fmt.Fprintln(os.Stderr, e.ID, "no participants:", err)
		}
		observations = append(observations, participants...)

		emit(map[string]any{"ledger": e.ID, "observations": observations})
	}
}

// processLedger decodes one raw LedgerCloseMeta and runs wallet-backend's real
// EffectsProcessor and SACEventsProcessor against every operation in it, exactly the way
// internal/indexer/indexer.go's getTransactionStateChanges calls them (same two
// processors, same per-operation loop, same ErrInvalidOpType skip) -- just without the
// worker pool, the buffer, a database, or (see the package comment) the reader's
// hash-based envelope/meta pairing.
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

	// tripwire's Rust side deserializes "observations" straight into a Vec, which
	// rejects JSON null -- a nil slice must not be allowed to marshal that way.
	observations := []observation{}

	for i := 0; i < n; i++ {
		tx := ingest.LedgerTransaction{
			Index:         uint32(i + 1), // 1-indexed, matching ingest.LedgerTransactionReader.Read()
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
				Transaction:    &tx,
				Operation:      op,
				LedgerSequence: tx.Ledger.LedgerSequence(),
				LedgerClosed:   tx.Ledger.ClosedAt(),
			}

			realStateChanges := processOperationWithBothProcessors(effectsProc, sacProc, opWrapper)

			// The set of accounts the REAL processors reported a trustline-created
			// StateChange for. This is the actual detection gate: an account missing
			// here means wallet-backend's own code did not see a trustline created for
			// it (the CAP-73 failure mode), and trustlineAssetObservations below must
			// not report one anyway just because the raw ledger entry change exists.
			trustlineCreatedAccounts := map[string]bool{}
			for _, sc := range realStateChanges {
				if obs := stateChangeToObservation(sc); obs != nil {
					observations = append(observations, obs)
				}
				if sc.StateChangeCategory == types.StateChangeCategoryTrustline && sc.StateChangeReason == types.StateChangeReasonAdd {
					trustlineCreatedAccounts[string(sc.AccountID)] = true
				}
			}

			// This adapter's own read of the same operation's ledger-entry changes,
			// used only to format the "asset" field as the CODE:ISSUER string
			// tripwire's manifest expects, for accounts the real processors above
			// already confirmed got a trustline-created StateChange. wallet-backend's
			// own canonical identity for an asset is a SAC contract address (see
			// SACEventsProcessor.processCreatedTrustlines's call to
			// asset.ContractID), not CODE:ISSUER -- a schema difference, not
			// something being faked here. See docs/wallet-backend-validation.md.
			for _, obs := range trustlineAssetObservations(opWrapper) {
				if trustlineCreatedAccounts[obs["account_id"].(string)] {
					observations = append(observations, obs)
				}
			}
		}
	}
	return observations, nil
}

// processOperationWithBothProcessors mirrors indexer.go's getTransactionStateChanges:
// call every processor for every operation, and ignore ErrInvalidOpType (SACEventsProcessor
// returns it for any operation that isn't InvokeHostFunction).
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

// stateChangeToObservation maps a real wallet-backend types.StateChange onto tripwire's
// replay-protocol observation shape (docs/replay-protocol.md), for the two kinds tripwire's
// manifest defines (crates/tripwire-replay/src/manifest.rs's Observation enum). Any other
// category/reason is irrelevant to this probe and is dropped here, not in wallet-backend.
func stateChangeToObservation(sc types.StateChange) observation {
	switch {
	case sc.StateChangeCategory == types.StateChangeCategorySigner && sc.StateChangeReason == types.StateChangeReasonAdd:
		if !sc.SignerAccountID.Valid {
			return nil
		}
		// SignerAccountID.Valid being true only means a non-empty string was assigned
		// (see types.NullSignerKeyBytea / utils.NullSignerKeyBytea) -- it says nothing
		// about whether that string could actually be stored. On a pre-fix checkout,
		// where signer_account_id went through types.AddressBytea instead of
		// types.SignerKeyBytea, a P... (CAP-40 signed-payload) key fails that
		// type's Value() round-trip; signerKeyStorable below is swapped per
		// checked-out commit to call whichever type that commit actually used.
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
		// The "asset" field is filled in separately by trustlineAssetObservations,
		// which reads the same ledger-entry change this StateChange was built from.
		// Returning a placeholder here would double-report; this branch exists only
		// to document that trustline-created rows are real StateChanges, not that
		// this function builds their full observation.
		return nil

	default:
		return nil
	}
}

// trustlineAssetObservations re-derives a candidate trustline_created observation per
// account straight from the operation's own ledger-entry changes -- the same Change slice
// SACEventsProcessor and EffectsProcessor both already read -- purely to format the
// CODE:ISSUER string tripwire's manifest expects. It does NOT decide whether a trustline
// was created: the caller (processLedger) only keeps an entry from here whose account_id
// is also in trustlineCreatedAccounts, i.e. one the real processors above actually
// reported. An indexer that failed to detect the change (the CAP-73 bug) has nothing in
// that set, so this function's candidates for that account are discarded, not reported.
func trustlineAssetObservations(opWrapper *processors.TransactionOperationWrapper) []observation {
	changes, err := opWrapper.Changes()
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

// canonicalTrustlineAsset matches tripwire's reference JS indexer's canonicalAsset(): the
// CODE:ISSUER form for a credit asset, "native" otherwise (never produced by a TrustLine
// entry, kept only for parity).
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

// signerKeyStorable is overridden per checked-out commit (see the two historical variants
// of this file this probe builds with); the current-main variant uses SignerKeyBytea,
// which stores all four signer key types including CAP-40's signed-payload (P...) form.
func signerKeyStorable(signerKey string) bool {
	_, err := types.SignerKeyBytea(signerKey).Value()
	return err == nil
}

// transactionParticipantObservations runs wallet-backend's real, unmodified ledger
// pipeline -- indexer.NewIndexer + indexer.ProcessLedger, the same entry point live
// ingestion uses, with no database -- and reports the participant set the resulting
// IndexerBuffer holds for each transaction. That set is what wallet-backend writes to
// transactions_accounts, so a participant missing here is a participant missing from the
// account's transaction history.
//
// The manifest doesn't record a network, and a transaction hash covers the network
// passphrase, so this tries testnet then pubnet and keeps the first ProcessLedger accepts:
// only the right network's hash matches the meta, and a wrong one fails with "unknown tx
// hash" rather than producing anything.
func transactionParticipantObservations(raw []byte) ([]observation, error) {
	var lcm xdr.LedgerCloseMeta
	if err := xdr.SafeUnmarshal(raw, &lcm); err != nil {
		return nil, fmt.Errorf("decoding LedgerCloseMeta: %w", err)
	}

	var errs []string
	for _, passphrase := range []string{network.TestNetworkPassphrase, network.PublicNetworkPassphrase} {
		pool := pond.NewPool(1)
		idx, err := indexer.NewIndexer(passphrase, pool, nil, false)
		if err != nil {
			pool.StopAndWait()
			return nil, fmt.Errorf("creating indexer: %w", err)
		}
		buf := indexer.NewIndexerBuffer()
		_, err = indexer.ProcessLedger(context.Background(), passphrase, lcm, idx, buf)
		pool.StopAndWait()
		if err != nil {
			errs = append(errs, err.Error())
			continue
		}

		hashByToID := map[int64]string{}
		for _, tx := range buf.GetTransactions() {
			hashByToID[tx.ToID] = string(tx.Hash)
		}
		observations := []observation{}
		for toID, accounts := range buf.GetTransactionsParticipants() {
			for account := range accounts {
				observations = append(observations, observation{
					"kind":             "transaction_participant",
					"transaction_hash": hashByToID[toID],
					"account_id":       account,
				})
			}
		}
		return observations, nil
	}
	return nil, fmt.Errorf("ProcessLedger accepted this ledger on neither network: %s", strings.Join(errs, "; "))
}
