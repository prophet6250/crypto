// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !purego

package xts

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"
	"fmt"

	"golang.org/x/crypto/internal/alias"
	"golang.org/x/sys/cpu"
)

const (
	// same function codes for pcc-compute-xts-aes 128,256
	kmFullXts128Code   int  = 82
	kmFullXts256Code   int  = 84
	AES128KeySize      int  = 16
	AES256KeySize      int  = 32
	kmFullXts128PBSize int  = 64
	ENCRYPT            bool = true
	DECRYPT            bool = false
)

type Cipher struct {
	k1, k2 cipher.Block

	functionCode int
	keyLength    int
	kmFullXtsPB  [96]byte
}

var hasFullXTS = cpu.S390X.HasFullXTS

//go:noescape
func kmFullXts(functionCode int, PB, dst, src []byte, modifierBit bool)

func newBlock(cipherFunc func([]byte) (cipher.Block, error), key []byte) (c *Cipher, err error) {
	c = &Cipher{}

	if c.k1, err = cipherFunc(key[:len(key)/2]); err != nil {
		return nil, err
	}

	c.k2, err = cipherFunc(key[len(key)/2:])

	if c.k1.BlockSize() != blockSize {
		err = errors.New("xts: cipher does not have a block size of 16")
	}

	// TODO: use len(key) as c.keyLength as whole key is copied into KM-FULL-XTS instruction
	c.keyLength = len(key) / 2

	switch c.keyLength {
	case AES128KeySize:
		c.functionCode = kmFullXts128Code
	case AES256KeySize:
		c.functionCode = kmFullXts256Code
	default:
		err = errors.New("xts: invalid key size")
	}

	// Copy both keys to km-full-xts parameter block
	copy(c.kmFullXtsPB[:c.keyLength], key[:c.keyLength])
	copy(c.kmFullXtsPB[c.keyLength:c.keyLength*2], key[c.keyLength:])

	return c, err
}

func (c *Cipher) Encrypt(ciphertext, plaintext []byte, sectorNum uint64) {
	if !hasFullXTS {
		fmt.Println("No support for KM-Full instruction")
		encryptGeneric(c.k1, c.k2, ciphertext, plaintext, sectorNum)
		return
	}

	if len(ciphertext) < len(plaintext) {
		panic("xts: ciphertext is smaller than plaintext")
	}
	if len(plaintext)%blockSize != 0 {
		panic("xts: plaintext is not a multiple of the block size")
	}
	if alias.InexactOverlap(ciphertext[:len(plaintext)], plaintext) {
		panic("xts: invalid buffer overlap")
	}

	// clear out the bytes after key in the param blocks
	clear(c.kmFullXtsPB[c.keyLength*2:])

	tweak := tweakPool.Get().(*[blockSize]byte)
	clear(tweak[:])

	// initialize tweak with sector number
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)

	// copy initial tweak to km-full-xts param block
	copy(c.kmFullXtsPB[c.keyLength*2:], tweak[:])

	// set NAP field to 1
	NAP := make([]byte, 16)
	binary.LittleEndian.PutUint64(NAP[0:], 1)
	binary.LittleEndian.PutUint64(NAP[8:], 0)
	copy(c.kmFullXtsPB[c.keyLength*2+blockSize:], NAP)

	if c.functionCode == kmFullXts128Code {
		kmFullXts(kmFullXts128Code, c.kmFullXtsPB[:kmFullXts128PBSize], ciphertext, plaintext, ENCRYPT)
	} else {
		kmFullXts(kmFullXts256Code, c.kmFullXtsPB[:], ciphertext, plaintext, ENCRYPT)
	}

	tweakPool.Put(tweak)
}

func (c *Cipher) Decrypt(plaintext, ciphertext []byte, sectorNum uint64) {
	if !hasFullXTS {
		fmt.Println("No support for KM-Full instruction")
		decryptGeneric(c.k1, c.k2, plaintext, ciphertext, sectorNum)
		return
	}

	if len(plaintext) < len(ciphertext) {
		panic("xts: plaintext is smaller than ciphertext")
	}
	if len(ciphertext)%blockSize != 0 {
		panic("xts: ciphertext is not a multiple of the block size")
	}
	if alias.InexactOverlap(plaintext[:len(ciphertext)], ciphertext) {
		panic("xts: invalid buffer overlap")
	}

	// clear out the bytes after key in the param blocks
	clear(c.kmFullXtsPB[c.keyLength*2:])

	tweak := tweakPool.Get().(*[blockSize]byte)
	clear(tweak[:])

	// initialize tweak with sector number
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)

	// copy initial tweak to km-full-xts param block
	copy(c.kmFullXtsPB[c.keyLength*2:], tweak[:])

	// set NAP field to 1
	NAP := make([]byte, 16)
	binary.LittleEndian.PutUint64(NAP[0:], 1)
	binary.LittleEndian.PutUint64(NAP[8:], 0)
	copy(c.kmFullXtsPB[c.keyLength*2+blockSize:], NAP)

	if c.functionCode == kmFullXts128Code {
		kmFullXts(kmFullXts128Code, c.kmFullXtsPB[:kmFullXts128PBSize], plaintext, ciphertext, DECRYPT)
	} else {
		kmFullXts(kmFullXts256Code, c.kmFullXtsPB[:], plaintext, ciphertext, DECRYPT)
	}

	tweakPool.Put(tweak)
}
