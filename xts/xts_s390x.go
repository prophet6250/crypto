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
	// same function codes for pcc-compute-xts-aes 128,256
	kmXTS128Code  int = 50
	kmXTS256Code  int = 52
	AES128KeySize int = 16
	AES256KeySize int = 32
	// xts parameter block sizes
	kmXTS128PBSize int = 32
	// pcc parameter block sizes
	pcc128PBSize int  = 80
	xtsParamSize int  = 16
	ENCRYPT      bool = true
	DECRYPT      bool = false
)

type Cipher struct {
	k1, k2 cipher.Block

	functionCode int
	keyLength    int
	kmXTSPB      [48]byte
	pccPB        [96]byte
}

var hasXTS = cpu.S390X.HasXTS

//go:noescape
func kmXts(functionCode int, PB, dst, src []byte, modifierBit bool)

//go:noescape
func pccComputeXtsParameter(functionCode int, PB []byte)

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
	case AES128KeySize:
		c.functionCode = kmXTS128Code
	case AES256KeySize:
		c.functionCode = kmXTS256Code
	default:
		err = errors.New("xts: invalid key size")
	}

	// copy K1 to KM-XTS's param block
	copy(c.kmXTSPB[:c.keyLength], key[:c.keyLength])
	// copy K2 to PCC's param block
	copy(c.pccPB[:c.keyLength], key[c.keyLength:])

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

	tweak := tweakPool.Get().(*[blockSize]byte)
	clear(tweak[:])

	// initialize tweak with sector number
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)

	// clear out the bytes after key in the param blocks
	clear(c.kmXTSPB[c.keyLength:])
	clear(c.pccPB[c.keyLength:])

	// copy tweak to pcc param block for XTS param generation
	copy(c.pccPB[c.keyLength:], tweak[:])

	/*
		PCC's Param block has the following:
		1. Cryptographic key (128/256-bit)
		2.Tweak value (128-bit)
		3. Block Sequential Number (128-bit)
		4. Intermediate Bit Index (128-bit)
		5. Computed XTS Parameter (128-bit)

		We copy the computed XTS parameter from PCC param block to KM-XTS param block
	*/
	if c.functionCode == kmXTS128Code {
		pccComputeXtsParameter(kmXTS128Code, c.pccPB[:pcc128PBSize])
		copy(c.kmXTSPB[AES128KeySize:], c.pccPB[AES128KeySize+xtsParamSize+32:pcc128PBSize])
		kmXts(kmXTS128Code, c.kmXTSPB[:kmXTS128PBSize], ciphertext, plaintext, ENCRYPT)
	} else {
		pccComputeXtsParameter(kmXTS256Code, c.pccPB[:])
		copy(c.kmXTSPB[AES256KeySize:], c.pccPB[AES256KeySize+xtsParamSize+32:])
		kmXts(kmXTS256Code, c.kmXTSPB[:], ciphertext, plaintext, ENCRYPT)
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

	tweak := tweakPool.Get().(*[blockSize]byte)
	clear(tweak[:])

	// initialize tweak with sector number
	binary.LittleEndian.PutUint64(tweak[:8], sectorNum)

	// clear out the bytes after key in the param blocks
	clear(c.kmXTSPB[c.keyLength:])
	clear(c.pccPB[c.keyLength:])

	// copy tweak to pcc param block for XTS param generation
	copy(c.pccPB[c.keyLength:], tweak[:])

	/*
		PCC's Param block has the following:
		1. Cryptographic key (128/256-bit)
		2.Tweak value (128-bit)
		3. Block Sequential Number (128-bit)
		4. Intermediate Bit Index (128-bit)
		5. Computed XTS Parameter (128-bit)

		We copy the computed XTS parameter from PCC param block to KM-XTS param block
	*/
	if c.functionCode == kmXTS128Code {
		pccComputeXtsParameter(kmXTS128Code, c.pccPB[:pcc128PBSize])
		copy(c.kmXTSPB[AES128KeySize:], c.pccPB[AES128KeySize+xtsParamSize+32:pcc128PBSize])
		kmXts(kmXTS128Code, c.kmXTSPB[:kmXTS128PBSize], plaintext, ciphertext, DECRYPT)
	} else {
		pccComputeXtsParameter(kmXTS256Code, c.pccPB[:])
		copy(c.kmXTSPB[AES256KeySize:], c.pccPB[AES256KeySize+xtsParamSize+32:])
		kmXts(kmXTS256Code, c.kmXTSPB[:], plaintext, ciphertext, DECRYPT)
	}

	tweakPool.Put(tweak)
}
