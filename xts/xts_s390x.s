//go:build s390x

#include "textflag.h"

// func km(functionCode int, PB, dst, src *byte, lenght int, modifierBit bool)
TEXT ·km(SB), NOSPLIT, $0-48
	MOVD functionCode+0(FP), R0

	// Load en/decipher flag
	MOVBZ modifierBit+40(FP), R6
	CMPBEQ R6, $0, decrypt
	JMP setup

decrypt:
	// Set bit 56 (modifier bit) for decryption
	OR $0x80, R0

setup:
	MOVD param_block+8(FP), R1
	MOVD ciphertxt_ptr+16(FP), R2
	MOVD plaintxt_ptr+24(FP), R4
	MOVD plaintxt_len+32(FP), R5

km_loop:
	KM	R2, R4		// cipher message (KM)
	BVS	km_loop		// branch back if interrupted
	XOR	R0, R0
	RET
