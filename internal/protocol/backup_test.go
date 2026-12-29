package protocol

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"io"
	"strings"
	"testing"
)

func packOf(t *testing.T, chunks ...BackupChunk) []byte {
	t.Helper()
	var b bytes.Buffer
	for _, c := range chunks {
		if err := WriteBackupChunk(&b, c); err != nil {
			t.Fatal(err)
		}
	}
	return b.Bytes()
}

func chunk(kind byte, data []byte) BackupChunk {
	return BackupChunk{Kind: kind, Hash: sha256.Sum256(data), Data: data}
}

func readAll(b []byte) (int, error) {
	r := NewBackupPackReader(bytes.NewReader(b))
	n := 0
	for {
		_, err := r.Next()
		if errors.Is(err, io.EOF) {
			return n, nil
		}
		if err != nil {
			return n, err
		}
		n++
	}
}

func TestBackupPackReader(t *testing.T) {
	good := packOf(t, chunk(BackupChunkData, []byte("eins")), chunk(BackupChunkManifest, bytes.Repeat([]byte{7}, 1000)))
	if n, err := readAll(good); err != nil || n != 2 {
		t.Fatalf("gültig: %d %v", n, err)
	}
	wrongHash := chunk(BackupChunkData, []byte("eins"))
	wrongHash.Hash[0] ^= 1
	tooBig := make([]byte, backupRecHead)
	tooBig[0] = BackupChunkData
	binary.BigEndian.PutUint32(tooBig[33:], MaxBackupChunk+1)
	bad := map[string][]byte{
		"leer":          nil,
		"hash":          packOf(t, wrongHash),
		"art":           packOf(t, chunk(9, []byte("x"))),
		"null":          packOf(t, BackupChunk{Kind: BackupChunkData, Hash: sha256.Sum256(nil)}),
		"zu groß":       tooBig,
		"abgeschnitten": good[:len(good)-1],
		"kopf halb":     append(append([]byte{}, good...), 1, 2, 3),
	}
	for name, b := range bad {
		if _, err := readAll(b); !errors.Is(err, ErrBackupPack) {
			t.Errorf("%s: %v", name, err)
		}
	}
	// Zu viele Chunks und zu viele Bytes.
	var many bytes.Buffer
	for i := 0; i <= MaxBackupPackChunks; i++ {
		WriteBackupChunk(&many, chunk(BackupChunkData, []byte{byte(i), byte(i >> 8), 1}))
	}
	if _, err := readAll(many.Bytes()); !errors.Is(err, ErrBackupPack) {
		t.Errorf("zu viele Chunks: %v", err)
	}
	var big bytes.Buffer
	for i := 0; i < MaxBackupPackBytes/MaxBackupChunk+1; i++ {
		d := bytes.Repeat([]byte{byte(i)}, MaxBackupChunk)
		WriteBackupChunk(&big, chunk(BackupChunkData, d))
	}
	if _, err := readAll(big.Bytes()); !errors.Is(err, ErrBackupPack) {
		t.Errorf("zu viele Bytes: %v", err)
	}
}

func TestBackupRequestsValidate(t *testing.T) {
	h := strings.Repeat("ab", 32)
	if (BackupBeginRequest{PolicyVersion: "v", Trigger: BackupTriggerSchedule}).Validate() != nil {
		t.Error("Beginn")
	}
	for _, r := range []BackupBeginRequest{{Trigger: BackupTriggerNow}, {PolicyVersion: "v", Trigger: "cmd"},
		{PolicyVersion: "a\nb", Trigger: BackupTriggerNow}, {PolicyVersion: "v", Trigger: BackupTriggerNow, CommandID: "; calc"}} {
		if r.Validate() == nil {
			t.Errorf("Beginn angenommen: %+v", r)
		}
	}
	if (BackupHaveRequest{Hashes: []string{h}}).Validate() != nil || (BackupCommitRequest{Manifest: []string{h}}).Validate() != nil {
		t.Error("Abgleich oder Abschluss")
	}
	for _, hs := range [][]string{nil, {strings.ToUpper(h)}, {h[:63]}, {"../" + h[3:]}, make([]string, MaxBackupHave+1)} {
		if (BackupHaveRequest{Hashes: hs}).Validate() == nil {
			t.Errorf("Abgleich angenommen: %d", len(hs))
		}
	}
	if (BackupEndRequest{Status: BackupEndAborted, Reason: "battery"}).Validate() != nil {
		t.Error("Ende")
	}
	for _, r := range []BackupEndRequest{{Status: "done", Reason: "x"}, {Status: BackupEndFailed, Reason: "; calc"},
		{Status: BackupEndFailed, Reason: "x", Detail: "a\x00b"}} {
		if r.Validate() == nil {
			t.Errorf("Ende angenommen: %+v", r)
		}
	}
}
