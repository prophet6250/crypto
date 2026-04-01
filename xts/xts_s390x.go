// Copyright 2026 The Go Authors. All rights reserved.
// Use of this source code is governed by a BSD-style
// license that can be found in the LICENSE file.

//go:build !purego

package xts

import (
	"crypto/cipher"
	"encoding/binary"
	"errors"

	"golang.org/x/crypto/internal/alias"
	"golang.org/x/sys/cpu"
)

const (
	xtsAES128Code        int  = 50
	xtsAES256Code        int  = 52
	xtsAES128KeySize     int  = 16
	xtsAES256KeySize     int  = 32
	xts128ParamBlockSize int  = 32
	xts256ParamBlockSize int  = 48
	ENCRYPT              bool = true
	DECRYPT              bool = false
)

type Cipher struct {
	k1, k2 cipher.Block

	functionCode int
	keyLength    int
	// Will pass a slice of 32/48 bytes depending on key size
	parameterBlock [48]byte
}

var hasXTS = cpu.S390X.HasXTS

//go:noescape
func kmXts(functionCode int, paramBlock, dst, src []byte, modifierBit bool)

func newBlock(cipherFunc func([]byte) (cipher.Block, error), key []byte) (c *Cipher, err error) {
	c = &Cipher{}

	if c.k1, err = cipherFunc(key[:len(key)/2]); err != nil {
		return nil, err
	}

	c.k2, err = cipherFunc(key[len(key)/2:])

	if c.k1.BlockSize() != blockSize {
		err = errors.New("xts: cipher does not have a block size of 16")
	}

	c.keyLength = len(key) / 2

	switch c.keyLength {
	case xtsAES128KeySize:
		c.functionCode = xtsAES128Code
	case xtsAES256KeySize:
		c.functionCode = xtsAES256Code
	default:
		err = errors.New("xts: invalid key size")
	}

	copy(c.parameterBlock[:c.keyLength], key[:c.keyLength])

	return c, err
}

func (c *Cipher) Encrypt(ciphertext, plaintext []byte, sectorNum uint64) {
	if !hasXTS {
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

	// Create initial tweak/XTS parameter
	tweak := tweakPool.Get().(*[blockSize]byte)
	clear(tweak[:])
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)
	c.k2.Encrypt(tweak[:], tweak[:])

	// Copy initial tweak/XTS parameter to parameter block, just after the key
	clear(c.parameterBlock[c.keyLength:])
	copy(c.parameterBlock[c.keyLength:], tweak[:])

	// Inovke KM-XTS using K1, initial tweak value to produce ciphertext
	if c.functionCode == xtsAES128Code {
		kmXts(c.functionCode, c.parameterBlock[:xts128ParamBlockSize], ciphertext, plaintext, ENCRYPT)
	} else {
		kmXts(c.functionCode, c.parameterBlock[:xts256ParamBlockSize], ciphertext, plaintext, ENCRYPT)
	}

	tweakPool.Put(tweak)
}

func (c *Cipher) Decrypt(plaintext, ciphertext []byte, sectorNum uint64) {
	if !hasXTS {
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

	// Create initial tweak/XTS parameter
	tweak := tweakPool.Get().(*[blockSize]byte)
	clear(tweak[:])
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)
	c.k2.Encrypt(tweak[:], tweak[:])

	// Copy initial tweak/XTS parameter to parameter block, just after the key
	clear(c.parameterBlock[c.keyLength:])
	copy(c.parameterBlock[c.keyLength:], tweak[:])

	// Inovke KM-XTS using K1, initial tweak value to produce ciphertext
	if c.functionCode == xtsAES128Code {
		kmXts(c.functionCode, c.parameterBlock[:xts128ParamBlockSize], plaintext, ciphertext, DECRYPT)
	} else {
		kmXts(c.functionCode, c.parameterBlock[:xts256ParamBlockSize], plaintext, ciphertext, DECRYPT)
	}

	tweakPool.Put(tweak)
}
