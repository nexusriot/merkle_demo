# Merkle Tree Demo

A tiny, deterministic **Merkle Tree** implementation in **Golang** using **SHA-256**, with:

- Domain-separated hashing (leaf vs internal nodes)
- Inclusion proofs
- Proof verification
- Support for odd number of leaves (last hash duplicated)

Demo, for educational use.

---

## Overview

- **Leaf hashing**
  ```
  H_leaf = SHA256(0x00 || data)
  ```

- **Internal node hashing**
  ```
  H_node = SHA256(0x01 || left || right)
  ```

- Deterministic Merkle root

- No external dependencies

---

## Installation

```bash
go get github.com/nexusriot/merkle_demo
```

(or copy the `merkle/` folder into your project)

---

## Basic Usage

```go
leaves := [][]byte{
    []byte("tx1"),
    []byte("tx2"),
    []byte("tx3"),
}

tree, err := merkle.New(leaves)
if err != nil {
    panic(err)
}

root := tree.Root()
fmt.Printf("Merkle root: %x\n", root)
```

---

## Inclusion Proofs

### Generate proof

```go
index := 1
proof, err := tree.Proof(index)
if err != nil {
    panic(err)
}
```

### Verify proof

```go
ok := merkle.VerifyProof(leaves[index], proof, root)
fmt.Println("included?", ok)
```

Returns `true` if the leaf belongs to the tree with the given root.

---

## Odd Number of Leaves

If a level has an odd number of nodes, the **last hash is duplicated**:

```
[a, b, c] → pair (a,b), (c,c)
```

This guarantees a valid binary tree and stable root.

---

## Tests

Run all tests:

```bash
go test ./...
```

## API Overview

```go
func New(leaves [][]byte) (*Tree, error)

func (t *Tree) Root() Hash

func (t *Tree) Proof(index int) ([]ProofStep, error)

func VerifyProof(
    leafData []byte,
    proof []ProofStep,
    root Hash,
) bool
```

---

## Data Structures

```go
type Hash [32]byte

type ProofStep struct {
    Sibling Hash
    IsLeft  bool
}
```

`IsLeft` indicates whether the sibling hash is on the **left side** of the concatenation.

---
## License

MIT

---
