package merkle

import (
	"crypto/sha256"
	"errors"
	"fmt"
)

// Hash is a 32-byte SHA-256 digest.
type Hash [32]byte

// ProofStep is one step in an inclusion proof.
// Sibling is the sibling hash at that tree level.
// IsLeft means: the sibling is on the LEFT side of the pair (so we hash sibling||current).
// If IsLeft is false: we hash current||sibling.
type ProofStep struct {
	Sibling Hash
	IsLeft  bool
}

// Tree stores all levels of the tree (level 0 = leaf hashes).
// levels[i] is a slice of hashes at that height.
type Tree struct {
	levels [][]Hash
}

// New builds a Merkle tree from raw leaf data bytes (each element is one leaf).
// Leaves are hashed as SHA256(0x00 || leafData)
// Internal nodes are SHA256(0x01 || left || right)
func New(leaves [][]byte) (*Tree, error) {
	if len(leaves) == 0 {
		return nil, errors.New("merkle: at least one leaf required")
	}

	level0 := make([]Hash, 0, len(leaves))
	for _, leaf := range leaves {
		level0 = append(level0, hashLeaf(leaf))
	}

	levels := [][]Hash{level0}
	cur := level0
	for len(cur) > 1 {
		next := make([]Hash, 0, (len(cur)+1)/2)
		for i := 0; i < len(cur); i += 2 {
			left := cur[i]
			right := left
			if i+1 < len(cur) {
				right = cur[i+1]
			}
			next = append(next, hashNode(left, right))
		}
		levels = append(levels, next)
		cur = next
	}

	return &Tree{levels: levels}, nil
}

// Root returns the Merkle root.
func (t *Tree) Root() Hash {
	return t.levels[len(t.levels)-1][0]
}

// LeafHash returns the hashed leaf at index i (level 0).
func (t *Tree) LeafHash(i int) (Hash, error) {
	if i < 0 || i >= len(t.levels[0]) {
		return Hash{}, fmt.Errorf("merkle: leaf index out of range: %d", i)
	}
	return t.levels[0][i], nil
}

// Proof returns an inclusion proof for the leaf at index i.
// The proof can be verified with VerifyProof using the raw leaf bytes and the returned root.
func (t *Tree) Proof(i int) ([]ProofStep, error) {
	if i < 0 || i >= len(t.levels[0]) {
		return nil, fmt.Errorf("merkle: leaf index out of range: %d", i)
	}

	steps := make([]ProofStep, 0, len(t.levels)-1)
	idx := i

	// For each level, find sibling and orientation.
	for level := 0; level < len(t.levels)-1; level++ {
		nodes := t.levels[level]

		// Determine sibling index.
		var sibIdx int
		var isLeft bool

		if idx%2 == 0 {
			// current is LEFT child, sibling is RIGHT (or duplicate itself if missing)
			sibIdx = idx + 1
			isLeft = false // sibling is on right, so current||sibling
			if sibIdx >= len(nodes) {
				sibIdx = idx // duplicate last
			}
		} else {
			// current is RIGHT child, sibling is LEFT
			sibIdx = idx - 1
			isLeft = true // sibling||current
		}

		steps = append(steps, ProofStep{
			Sibling: nodes[sibIdx],
			IsLeft:  isLeft,
		})

		// move to parent
		idx = idx / 2
	}

	return steps, nil
}

// VerifyProof verifies that leafData is included in a tree with given root,
// using the provided proof steps.
func VerifyProof(leafData []byte, proof []ProofStep, root Hash) bool {
	cur := hashLeaf(leafData)

	for _, step := range proof {
		if step.IsLeft {
			cur = hashNode(step.Sibling, cur)
		} else {
			cur = hashNode(cur, step.Sibling)
		}
	}

	return cur == root
}

func hashLeaf(data []byte) Hash {
	// SHA256(0x00 || data)
	h := sha256.New()
	h.Write([]byte{0x00})
	h.Write(data)
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}

func hashNode(left, right Hash) Hash {
	// SHA256(0x01 || left || right)
	h := sha256.New()
	h.Write([]byte{0x01})
	h.Write(left[:])
	h.Write(right[:])
	var out Hash
	copy(out[:], h.Sum(nil))
	return out
}
