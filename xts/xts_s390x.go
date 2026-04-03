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
	kmFullXts256PBSize int  = 96
	ENCRYPT            bool = true
	DECRYPT            bool = false
)

type Cipher struct {
	k1, k2 cipher.Block

	functionCode int
	keyLength    int
	keyBytes     [64]byte
}

var hasFullXTS = cpu.S390X.HasFullXTS

//go:noescape
func kmFullXts(functionCode int, PB, dst, src []byte, modifierBit bool)

func newBlock(cipherFunc func([]byte) (cipher.Block, error), key []byte) (c *Cipher, err error) {
	c = &Cipher{}

	c.keyLength = len(key) / 2
	if c.k1, err = cipherFunc(key[:c.keyLength]); err != nil {
		return nil, err
	}

	c.k2, err = cipherFunc(key[c.keyLength:])

	if c.k1.BlockSize() != blockSize {
		err = errors.New("xts: cipher does not have a block size of 16")
	}

	copy(c.keyBytes[:], key)

	switch c.keyLength {
	case AES128KeySize:
		c.functionCode = kmFullXts128Code
	case AES256KeySize:
		c.functionCode = kmFullXts256Code
	default:
		err = errors.New("xts: invalid key size")
	}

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

	tweak := tweakPool.Get().(*[blockSize]byte)
	clear(tweak[:])

	// initialize tweak with sector number
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)

	// set NAP field to 1
	NAP := make([]byte, 16)
	binary.LittleEndian.PutUint64(NAP[0:], 1)
	binary.LittleEndian.PutUint64(NAP[8:], 0)

	var paramBlock []byte
	if c.functionCode == kmFullXts128Code {
		paramBlock = make([]byte, kmFullXts128PBSize)
	} else {
		paramBlock = make([]byte, kmFullXts256PBSize)
	}

	// copy whole key in the param block
	copy(paramBlock, c.keyBytes[:c.keyLength*2])

	// copy tweak after key(s) in param block
	copy(paramBlock[c.keyLength*2:], tweak[:])

	// copy NAP after tweak field in param block
	copy(paramBlock[c.keyLength*2+blockSize:], NAP)

	// invoke KM-FULL-XTS
	kmFullXts(c.functionCode, paramBlock, ciphertext, plaintext, ENCRYPT)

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

	tweak := tweakPool.Get().(*[blockSize]byte)
	clear(tweak[:])

	// initialize tweak with sector number
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)

	// set NAP field to 1
	NAP := make([]byte, 16)
	binary.LittleEndian.PutUint64(NAP[0:], 1)
	binary.LittleEndian.PutUint64(NAP[8:], 0)

	var paramBlock []byte
	if c.functionCode == kmFullXts128Code {
		paramBlock = make([]byte, kmFullXts128PBSize)
	} else {
		paramBlock = make([]byte, kmFullXts256PBSize)
	}

	// copy whole key in the param block
	copy(paramBlock, c.keyBytes[:c.keyLength*2])

	// copy tweak after key(s) in param block
	copy(paramBlock[c.keyLength*2:], tweak[:])

	// copy NAP after tweak field in param block
	copy(paramBlock[c.keyLength*2+blockSize:], NAP)

	// invoke KM-FULL-XTS
	kmFullXts(c.functionCode, paramBlock, plaintext, ciphertext, DECRYPT)

	tweakPool.Put(tweak)
}
