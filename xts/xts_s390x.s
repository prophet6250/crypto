//go:build s390x

#include "textflag.h"

// KM-XTS-AES (function codes 50, 52)
// func kmXts(functionCode int, paramBlock, dst, src []byte, modiferBit bool)
TEXT ·kmXts(SB), NOSPLIT, $0-88
	// Load function code into R0
	MOVD functionCode+0(FP), R0

	// Load encrypt flag and set modifier bit if decrypting
	MOVBZ modiferBit+80(FP), R6
	CMPBEQ R6, $0, decrypt
	JMP setup

decrypt:
	// Set bit 56 (modifier bit) for decryption
	OR $0x80, R0

setup:
	// Load Parmeter Block (NEED)
	MOVD param_block+8(FP), R1

	// Load destination pointer (NEED)
	MOVD ciphertxt_ptr+32(FP), R2

	// Load source pointer (NEED)
	MOVD plaintxt_ptr+56(FP), R4

	// Load source data length (NEED)
	MOVD plaintxt_len+40(FP), R5

km_loop:
	// Execute KM instruction
	// KM instruction format: KM R1, R2 where R1=first operand (dst), R2=second operand (src)
	// R0 contains function code, R1 contains parameter block address
	// The actual operands are in R2 (dst) and R4 (src)
	KM R2, R4

	// Loop until all data processed (R5 = 0)
	// KM instruction updates R2, R4, R5 automatically
	CMPBNE R5, $0, km_loop

	RET

// func pccComputeXtsParameter(functionCode int, PB []byte)
TEXT ·pccComputeXtsParameter(SB), NOSPLIT, $0-32
	MOVD functionCode+0(FP), R0
	MOVD param_block+8(FP), R1

	WORD $0xB92C0000

	RET
