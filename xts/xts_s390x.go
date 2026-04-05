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
	kmXts128Code       int  = 50
	kmXts256Code       int  = 52
	kmFullXts128Code   int  = 82
	kmFullXts256Code   int  = 84
	aes128Code         int  = 18
	aes256Code         int  = 20
	AES128KeySize      int  = 16
	AES256KeySize      int  = 32
	kmXts128PBSize     int  = 32
	kmXts256PBSize     int  = 48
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

var hasXTS = cpu.S390X.HasXTS
var hasFullXTS = cpu.S390X.HasFullXTS

//go:noescape
func km(functionCode int, PB, dst, src []byte, modifierBit bool)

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

	if hasXTS {
		copy(c.keyBytes[:c.keyLength*2], key)

		switch c.keyLength {
		case AES128KeySize:
			c.functionCode = kmXts128Code
		case AES256KeySize:
			c.functionCode = kmXts256Code
		default:
			err = errors.New("xts: invalid key size")
		}

		if hasFullXTS {
			// KM-FULL-XTS function codes are 82, 84 (+32 from KM-XTS function codes, i.e. 50, 52)
			c.functionCode += 32
		}

	}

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

	var paramBlock []byte
	switch c.functionCode {
	case kmXts128Code:
		paramBlock = make([]byte, kmXts128PBSize)
	case kmXts256Code:
		paramBlock = make([]byte, kmXts256PBSize)
	case kmFullXts128Code:
		paramBlock = make([]byte, kmFullXts128PBSize)
	case kmFullXts256Code:
		paramBlock = make([]byte, kmFullXts256PBSize)
	}

	invokeKM(c, paramBlock, sectorNum, ciphertext, plaintext, ENCRYPT)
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

	var paramBlock []byte
	switch c.functionCode {
	case kmXts128Code:
		paramBlock = make([]byte, kmXts128PBSize)
	case kmXts256Code:
		paramBlock = make([]byte, kmXts256PBSize)
	case kmFullXts128Code:
		paramBlock = make([]byte, kmFullXts128PBSize)
	case kmFullXts256Code:
		paramBlock = make([]byte, kmFullXts256PBSize)
	}

	invokeKM(c, paramBlock, sectorNum, plaintext, ciphertext, DECRYPT)
}

func invokeKM(c *Cipher, paramBlock []byte, sectorNum uint64, dst, src []byte, modifier bool) {
	var tweak [blockSize]byte
	clear(tweak[:])
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)

	if hasFullXTS {
		setupKmFullXtsParamBlock(c, paramBlock, tweak)
	} else {
		setupKmXtsParamBlock(c, paramBlock, tweak)
	}

	km(c.functionCode, paramBlock, dst, src, modifier)
}

func setupKmXtsParamBlock(c *Cipher, paramBlock []byte, tweak [16]byte) {
	/*
		KM-XTS Parameter Block
		1. 128/256-bit Data Key
		2. 128-bit XTS Parameter
	*/

	// copy only data key (first half) to param block
	copy(paramBlock[:c.keyLength], c.keyBytes[:c.keyLength])

	// produce XTS parameter
	if c.functionCode == kmFullXts128Code || c.functionCode == kmXts128Code {
		km(aes128Code, c.keyBytes[c.keyLength:], tweak[:], tweak[:], ENCRYPT)
	} else {
		km(aes256Code, c.keyBytes[c.keyLength:], tweak[:], tweak[:], ENCRYPT)
	}

	// copy tweak after key in param block
	copy(paramBlock[c.keyLength:c.keyLength+blockSize], tweak[:])
}

func setupKmFullXtsParamBlock(c *Cipher, paramBlock []byte, tweak [16]byte) {
	fullKeyLength := c.keyLength * 2
	/*
		KM-FULL-XTS Parameter Block
		1. 256/512-bit Full Key (Data + Tweak Key)
		2. 128-bit Initial Tweak Value
		3. 128-bit Next Alpha Power
	*/

	// copy full key in the param block
	copy(paramBlock[:fullKeyLength], c.keyBytes[:fullKeyLength])

	// copy tweak after full key in param block
	copy(paramBlock[fullKeyLength:fullKeyLength+blockSize], tweak[:])

	napOffset := fullKeyLength + blockSize
	// initialize NAP field with 1
	binary.LittleEndian.PutUint64(paramBlock[napOffset:], 1)
}
