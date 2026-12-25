package evidence

// FIND-013 multi-record crash recovery for the batched evidence append path.
// Split out of evidence_ledger_crypto.go to keep every touched file under the
// VGT 500-line rule.

import (
	"bufio"
	"crypto/ed25519"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/visiongaiatechnology/gedefense/control/internal/secguard"
)

// readEvidenceTailLines returns the raw records written after `sealed`, bounded to
// `limit` records and 4 MiB per line. A non-newline-terminated final line is a
// torn write and is ignored (the unacknowledged batch is dropped back to the
// authenticated checkpoint by the caller).
func readEvidenceTailLines(path string, sealed uint64, limit int) ([][]byte, error) {
	if limit < 1 {
		limit = 1
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil {
		return nil, err
	}
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 4096), 4<<20)
	var lines uint64
	tail := make([][]byte, 0, limit)
	for scanner.Scan() {
		lines++
		if lines <= sealed {
			continue
		}
		if len(tail) >= limit {
			return nil, errors.New("unsealed evidence batch exceeds the bounded recovery window")
		}
		tail = append(tail, append([]byte(nil), scanner.Bytes()...))
	}
	if err := scanner.Err(); err != nil {
		return nil, err
	}
	if info.Size() > 0 && len(tail) > 0 {
		last := make([]byte, 1)
		if _, err := file.ReadAt(last, info.Size()-1); err != nil && !errors.Is(err, io.EOF) {
			return nil, err
		}
		if last[0] != '\n' {
			// Torn final record: never authenticated, never acknowledged.
			tail = tail[:len(tail)-1]
		}
	}
	return tail, nil
}

// verifyUnsealedEvidenceBatch validates a crash-left AppendBatch tail (several
// records written, checkpoint not yet updated) as a strict continuation of the
// authenticated checkpoint. It never mutates: the caller truncates only after a
// fully valid chain.
func verifyUnsealedEvidenceBatch(path string, publicKey ed25519.PublicKey, storage *secguard.StorageCipher, checkpoint evidenceCheckpoint) error {
	window, err := readEvidenceTailLines(path, checkpoint.Sequence, evidenceRecentLimit*4)
	if err != nil {
		return err
	}
	if len(window) == 0 {
		return nil
	}
	previous := checkpoint.HeadHash
	sequence := checkpoint.Sequence
	for index, raw := range window {
		sequence++
		line := raw
		if storage != nil {
			line, _, err = storage.Decrypt(path, "evidence-record", line, &sequence)
			if err != nil {
				return fmt.Errorf("unsealed record %d decrypt: %w", sequence, err)
			}
		}
		record, err := decodeEvidenceRecord(line)
		if err != nil {
			return fmt.Errorf("unsealed record %d decode: %w", sequence, err)
		}
		if err := verifyEvidenceRecord(record, sequence, previous, publicKey); err != nil {
			return fmt.Errorf("unsealed record %d verify: %w", sequence, err)
		}
		previous = record.Hash
		if index >= evidenceIncrementalChunkRecords {
			return errors.New("unsealed evidence batch exceeds the bounded recovery window")
		}
	}
	return nil
}
