package merkle

import (
	"bytes"
	"encoding/hex"
	"testing"
)

func TestMerkleTree_RootStableAndProofsVerify(t *testing.T) {
	leaves := [][]byte{
		[]byte("tx-1: alice->bob 10"),
		[]byte("tx-2: bob->carol 3"),
		[]byte("tx-3: dave->erin 7"),
		[]byte("tx-4: erin->frank 1"),
		[]byte("tx-5: mint 100"),
	}

	tree, err := New(leaves)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	root := tree.Root()
	if root == (Hash{}) {
		t.Fatalf("root should not be zero")
	}

	// Check every leaf proof verifies against root.
	for i := range leaves {
		proof, err := tree.Proof(i)
		if err != nil {
			t.Fatalf("Proof(%d) error: %v", i, err)
		}
		if !VerifyProof(leaves[i], proof, root) {
			t.Fatalf("VerifyProof failed for leaf %d", i)
		}
	}

	// Proof should fail if leaf data is modified.
	proof, _ := tree.Proof(2)
	bad := []byte("tx-3: dave->erin 7000") // modified
	if VerifyProof(bad, proof, root) {
		t.Fatalf("VerifyProof should fail for modified leaf")
	}
}

func TestMerkleTree_OddLeavesDuplicatedLast(t *testing.T) {
	leaves := [][]byte{
		[]byte("a"),
		[]byte("b"),
		[]byte("c"), // odd count
	}

	tree, err := New(leaves)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	root := tree.Root()

	// Proof for last leaf should still verify (duplication rule).
	proof, err := tree.Proof(2)
	if err != nil {
		t.Fatalf("Proof() error: %v", err)
	}
	if !VerifyProof(leaves[2], proof, root) {
		t.Fatalf("VerifyProof failed for odd-leaf last element")
	}
}

func TestMerkleTree_LeafHashMatchesVerificationHash(t *testing.T) {
	leaves := [][]byte{
		[]byte("hello"),
		[]byte("world"),
		[]byte("ololo"),
	}
	tree, err := New(leaves)
	if err != nil {
		t.Fatalf("New() error: %v", err)
	}

	h0, err := tree.LeafHash(0)
	if err != nil {
		t.Fatalf("LeafHash error: %v", err)
	}

	// Recompute leaf hash via proof verification entry point.
	// (VerifyProof calls hashLeaf internally.)
	recomputed := hashLeaf(leaves[0])

	if !bytes.Equal(h0[:], recomputed[:]) {
		t.Fatalf("leaf hash mismatch: got %s want %s",
			hex.EncodeToString(h0[:]),
			hex.EncodeToString(recomputed[:]),
		)
	}
}
