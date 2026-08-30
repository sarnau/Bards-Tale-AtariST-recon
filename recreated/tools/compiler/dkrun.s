| dkrun.s -- run a period Atari ST compiler on an emulated ST.
|
| Every one of these compilers is a .TTP, which is how TOS asks for a command
| line, and nothing here can type into that dialog; Hatari's autostart hands a
| program an empty tail.  So this stands in for the batch file.  It reads
| C:\CMD.TXT, one command per line as
|
|	C:\CP68.PRG| u.c u.i
|
| -- path, a bar, then the tail exactly as the .TTP dialog would take it --
| and Pexecs each in turn, writing what each returned to C:\LOG.TXT, because a
| program that ends lets the desktop wipe the console.
|
| The children's own console output goes to C:\ERR.TXT, by Fforcing handles 1
| and 2 before they start -- a compiler's diagnostics are the whole point of
| running it, and they would otherwise be gone before anyone could read them.
| Handle 0 is Fforced to C:\KEYS.TXT, a file of newlines, because cc stops at
| "type return to continue" when it does not like something and would sit there
| for ever with nobody at the keyboard.
|
| The one thing worth remembering: shrink to text+data+bss+basepage alone and
| the stack, which sits at the top of the TPA, is inside what you just gave
| back.  The child loads over it and never returns.  Hence the 4K and the move
| to sp before the Mshrink.
|
| Build with build.sh --dk <workdir>; the work directory becomes C:.

	.text
	move.l	4(sp),a5
	move.l	12(a5),d0
	add.l	20(a5),d0
	add.l	28(a5),d0
	add.l	#0x1100,d0		| basepage and a 4K stack
	move.l	a5,a0
	add.l	d0,a0
	move.l	a0,sp			| stack inside the block we keep
	move.l	d0,-(sp)
	move.l	a5,-(sp)
	clr.w	-(sp)
	move.w	#0x4a,-(sp)		| Mshrink
	trap	#1
	lea	12(sp),sp

	clr.w	-(sp)			| Fcreate("C:\LOG.TXT", 0)
	pea	logname(pc)
	move.w	#0x3c,-(sp)
	trap	#1
	lea	8(sp),sp
	move.w	d0,d4			| log handle

	clr.w	-(sp)			| Fcreate("C:\ERR.TXT", 0) -- what the children say
	pea	errname(pc)
	move.w	#0x3c,-(sp)
	trap	#1
	lea	8(sp),sp
	move.w	d0,d5

	move.w	d5,-(sp)		| Fforce(1, err)
	move.w	#1,-(sp)
	move.w	#0x46,-(sp)
	trap	#1
	lea	6(sp),sp
	move.w	d5,-(sp)		| Fforce(2, err)
	move.w	#2,-(sp)
	move.w	#0x46,-(sp)
	trap	#1
	lea	6(sp),sp

	clr.w	-(sp)			| Fopen("C:\KEYS.TXT", read)
	pea	keysname(pc)
	move.w	#0x3d,-(sp)
	trap	#1
	lea	8(sp),sp
	tst.l	d0
	bmi	1f
	move.w	d0,-(sp)		| Fforce(0, keys)
	move.w	#0,-(sp)
	move.w	#0x46,-(sp)
	trap	#1
	lea	6(sp),sp
1:
	clr.w	-(sp)			| Fopen("C:\CMD.TXT", read)
	pea	cmdname(pc)
	move.w	#0x3d,-(sp)
	trap	#1
	lea	8(sp),sp
	tst.l	d0
	bmi	nofile
	move.w	d0,d3

	pea	buf(pc)			| Fread the lot
	move.l	#8192,-(sp)
	move.w	d3,-(sp)
	move.w	#0x3f,-(sp)
	trap	#1
	lea	12(sp),sp
	move.l	d0,d2

	move.w	d3,-(sp)		| Fclose
	move.w	#0x3e,-(sp)
	trap	#1
	addq.l	#4,sp

	lea	buf(pc),a2
	move.l	a2,a6
	add.l	d2,a6
	clr.b	(a6)

next:
	cmp.l	a6,a2
	bcc	fin
	move.b	(a2),d0
	beq	fin
	cmpi.b	#13,d0
	beq	skip
	cmpi.b	#10,d0
	beq	skip

	move.l	a2,a3			| path starts here
1:	move.b	(a2)+,d0
	beq	fin
	cmpi.b	#'|',d0
	bne	1b
	clr.b	-1(a2)			| terminate it at the bar

	lea	tbuf+1(pc),a1		| copy the tail, room for its length
	moveq	#0,d3
2:	move.b	(a2),d0
	beq	3f
	cmpi.b	#13,d0
	beq	3f
	cmpi.b	#10,d0
	beq	3f
	move.b	d0,(a1)+
	addq.l	#1,a2
	addq.w	#1,d3
	bra	2b
3:	clr.b	(a1)
	lea	tbuf(pc),a4
	move.b	d3,(a4)
	bsr	run
	bra	next
skip:	addq.l	#1,a2
	bra	next

nofile:
	lea	m_nofile(pc),a3
	bsr	logs
fin:
	lea	m_done(pc),a3
	bsr	logs
	move.w	d4,-(sp)
	move.w	#0x3e,-(sp)		| Fclose the log
	trap	#1
	addq.l	#4,sp
	move.w	d5,-(sp)
	move.w	#0x3e,-(sp)		| and what the children said
	trap	#1
	addq.l	#4,sp
	clr.w	-(sp)
	trap	#1			| Pterm0

run:					| a3 = path, a4 = pascal tail
	move.l	a3,-(sp)
	move.l	a4,-(sp)
	bsr	logs
	lea	nl(pc),a3
	bsr	logs
	move.l	(sp)+,a4
	move.l	(sp)+,a3
	clr.l	-(sp)			| inherit the environment
	move.l	a4,-(sp)
	move.l	a3,-(sp)
	clr.w	-(sp)			| mode 0: load and go
	move.w	#0x4b,-(sp)		| Pexec
	trap	#1
	lea	16(sp),sp
	move.l	d0,d7
	bsr	loghex
	rts

logs:					| a3 -> NUL string, write to d4
	move.l	a3,a0
	moveq	#0,d0
1:	tst.b	(a0)+
	beq	2f
	addq.l	#1,d0
	bra	1b
2:	move.l	a3,-(sp)
	move.l	d0,-(sp)
	move.w	d4,-(sp)
	move.w	#0x40,-(sp)		| Fwrite
	trap	#1
	lea	12(sp),sp
	rts

loghex:					| d7 -> " = xxxxxxxx" and a newline
	lea	hbuf(pc),a1
	move.b	#' ',(a1)+
	move.b	#'=',(a1)+
	move.b	#' ',(a1)+
	moveq	#7,d6
1:	rol.l	#4,d7
	move.l	d7,d0
	andi.w	#15,d0
	addi.w	#'0',d0
	cmpi.w	#'9',d0
	ble	2f
	addi.w	#7,d0
2:	move.b	d0,(a1)+
	dbra	d6,1b
	move.b	#13,(a1)+
	move.b	#10,(a1)+
	clr.b	(a1)
	lea	hbuf(pc),a3
	bsr	logs
	rts

logname: .asciz	"C:\\LOG.TXT"
errname: .asciz	"C:\\ERR.TXT"
keysname: .asciz "C:\\KEYS.TXT"
cmdname: .asciz	"C:\\CMD.TXT"
m_nofile: .asciz "no CMD.TXT\r\n"
m_done:	.asciz	"done\r\n"
nl:	.byte	13,10,0
	.even
hbuf:	.space	16
tbuf:	.space	160
buf:	.space	8192
