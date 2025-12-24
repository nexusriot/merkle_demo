package main

import (
	"encoding/hex"
	"fmt"
	"log"

	"github.com/nexusriot/merkle_demo/merkle"
)

func main() {
	leaves := [][]byte{
		[]byte("a"),
		[]byte("b"),
		[]byte("c"),
		[]byte("d"),
		[]byte("e"),
	}

	tree, err := merkle.New(leaves)
	if err != nil {
		log.Fatal(err)
	}

	root := tree.Root()
	fmt.Println("root:", hex.EncodeToString(root[:]))

	i := 2
	proof, _ := tree.Proof(i)

	ok := merkle.VerifyProof(leaves[i], proof, root)
	fmt.Printf("leaf %d included? %v\n", i, ok)
}
