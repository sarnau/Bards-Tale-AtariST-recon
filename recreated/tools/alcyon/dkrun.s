| dkrun.s -- run the developer kit's own Alcyon C on an emulated ST.
|
| The kit's driver is C.BAT, fed to BATCH.TTP, and a .TTP is how TOS asks
| for a command line.  Nothing here can type into that dialog, and Hatari's
| autostart hands a program an empty tail, so this stands in for the batch
| file: it Pexecs cp68, c068 and c168 in turn with the arguments C.BAT
| would have passed, and writes what each one returned to C:\LOG.TXT,
| because a program that ends lets the desktop wipe the console.
|
| The one thing worth remembering: shrink to text+data+bss+basepage alone
| and the stack, which sits at the top of the TPA, is inside what you just
| gave back.  The child loads over it and never returns.  Hence the 4K and
| the move to sp before the Mshrink.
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
	move.w	#0x4a,-(sp)
	trap	#1
	lea	12(sp),sp

	clr.w	-(sp)			| Fcreate("C:\LOG.TXT", 0)
	pea	logname(pc)
	move.w	#0x3c,-(sp)
	trap	#1
	lea	8(sp),sp
	move.w	d0,d4			| handle

	lea	m_start(pc),a3
	bsr	logs

	lea	prg_cp(pc),a3
	lea	cmd_cp(pc),a4
	bsr	run
	lea	prg_c0(pc),a3
	lea	cmd_c0(pc),a4
	bsr	run
	lea	prg_c1(pc),a3
	lea	cmd_c1(pc),a4
	bsr	run

	lea	m_done(pc),a3
	bsr	logs
	move.w	d4,-(sp)
	move.w	#0x3e,-(sp)		| Fclose
	trap	#1
	addq.l	#4,sp
	clr.w	-(sp)
	trap	#1			| Pterm0

run:
	move.l	a3,-(sp)
	move.l	a4,-(sp)
	bsr	logs			| which program
	lea	nl(pc),a3
	bsr	logs
	move.l	(sp)+,a4
	move.l	(sp)+,a3
	clr.l	-(sp)
	move.l	a4,-(sp)
	move.l	a3,-(sp)
	clr.w	-(sp)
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

loghex:					| d7 -> " = xxxxxxxx" + CRLF
	lea	hbuf(pc),a1
	move.b	#' ',(a1)+
	move.b	#'=',(a1)+
	move.b	#' ',(a1)+
	moveq	#7,d6
1:	rol.l	#4,d7
	move.l	d7,d5
	andi.w	#15,d5
	addi.w	#'0',d5
	cmpi.w	#'9',d5
	ble	2f
	addi.w	#7,d5
2:	move.b	d5,(a1)+
	dbra	d6,1b
	move.b	#13,(a1)+
	move.b	#10,(a1)+
	clr.b	(a1)
	lea	hbuf(pc),a3
	bsr	logs
	rts

logname: .asciz	"C:\\LOG.TXT"
m_start: .asciz	"start\r\n"
m_done:	.asciz	"all three done\r\n"
nl:	.byte	13,10,0
prg_cp:	.asciz	"C:\\CP68.PRG"
prg_c0:	.asciz	"C:\\C068.PRG"
prg_c1:	.asciz	"C:\\C168.PRG"
cmd_cp:	.byte	cp_e-cp_b
cp_b:	.ascii	" u.c u.i"
cp_e:	.byte	0
cmd_c0:	.byte	c0_e-c0_b
c0_b:	.ascii	" u.i u.1 u.2 u.3 -f"
c0_e:	.byte	0
cmd_c1:	.byte	c1_e-c1_b
c1_b:	.ascii	" u.1 u.2 u.s"
c1_e:	.byte	0
	.even
hbuf:	.space	16
