#! /usr/bin/env perl
# Copyright 2006-2023 The OpenSSL Project Authors. All Rights Reserved.
#
# Licensed under the OpenSSL license (the "License").  You may not use
# this file except in compliance with the License.  You can obtain a copy
# in the file LICENSE in the source distribution or at
# https://www.openssl.org/source/license.html

#
# ====================================================================
# Written by Andy Polyakov <appro@openssl.org> for the OpenSSL
# project. The module is, however, dual licensed under OpenSSL and
# CRYPTOGAMS licenses depending on where you obtain it. For further
# details see http://www.openssl.org/~appro/cryptogams/.
# ====================================================================

# Loongarch64 LSX and LASX adaptation by <zhuchen@loongson.cn>,
# <lujingfeng@loongson.cn> and <shichenlong@loongson.cn>
#


($zero,$ra,$tp,$sp)=map("\$r$_",(0..3));
($a0,$a1,$a2,$a3,$a4,$a5,$a6,$a7)=map("\$r$_",(4..11));
($v0,$v1)=map("\$r$_",(4..5));
($t0,$t1,$t2,$t3,$t4,$t5,$t6,$t7,$t8,$t9)=map("\$r$_",(12..21));
($s0,$s1,$s2,$s3,$s4,$s5,$s6,$s7)=map("\$r$_",(23..30));
($vr0,$vr1,$vr2,$vr3,$vr4,$vr5,$vr6,$vr7,$vr8,$vr9,$vr10,$vr11,$vr12,$vr13,$vr14,$vr15,$vr16,$vr17,$vr18,$vr19)=map("\$vr$_",(0..19));
($xr0,$xr1,$xr2,$xr3,$xr4,$xr5,$xr6,$xr7,$xr8,$xr9,$xr10,$xr11,$xr12,$xr13,$xr14,$xr15,$xr16,$xr17,$xr18,$xr19)=map("\$xr$_",(0..19));
($fp)=map("\$r$_",(22));

    $PTR_LA = "li.d";
    $PTR_ADD= "addi.d";
    $PTR_INS= "bstrins.d";
    $REG_S  = "st.d";
    $REG_L  = "ld.d";
    $PTR_SLL= "sll.d";
    $SZREG  = 8;


for (@ARGV) {   $output=$_ if (/\w[\w\-]*\.\w+$/);      }
open STDOUT,">$output";
while (($output=shift) && ($output!~/\w[\w\-]*\.\w+$/)) {}
open STDOUT,">$output";

$ctx="\$a0";	# 1st arg
$inp="\$a1";	# 2nd arg
$num="\$a2";	# 3rd arg

# reassign arguments in order to produce more compact code
$ctx=$a4;
$inp=$a5;
$num=$a6;

$bt0=$t5;
$bt1=$s4;
$bt2=$a3;
@xi=($a2,$fp,$s2);
$A=$a1;
$B=$a0;
$C=$a7;
$D=$s0;
$E=$s1;

@V=($A,$B,$C,$D,$E);

$code.=<<___;
.text
.extern	OPENSSL_loongarchcap_P

.globl	sha1_block_data_order
.align	4
sha1_block_data_order:
	la.local	$t0,OPENSSL_loongarchcap_P
	ld.w		$t1,$t0,0
	addi.w		$t2,$zero,1
	slli.w		$t3,$t2,7
	and		$t4,$t3,$t1
	bne		$t4,$zero,_lasx_shortcut
	slli.w		$t3,$t2,6
	and		$t4,$t3,$t1
	bne		$t4,$zero,_lsx_shortcut
	b		_la_shortcut

.size	sha1_block_data_order,.-sha1_block_data_order
___
{{{
my $Xi=4;
my @X=map("\$vr$_",(4..7,0..3));
my @Tx=map("\$vr$_",(8..10));
my $Kx=$vr11;
my $vr_zero=$vr18;
my $xr_zero=$xr18;
my @V=($A,$B,$C,$D,$E)=($t5,$s4,$a3,$a2,$fp);	# size optimization
my @T=($a1,$a0);
my $j=0;
my $rx=0;
my $K_XX_XX=$s2;


{ my $sn;
sub align32() {
  ++$sn;
$code.=<<___;
    b   .Lalign32_$sn	# see "Decoded ICache" in manual
.align	32
.Lalign32_$sn:
___
}
}

sub AUTOLOAD()		# thunk [simplified] 32-bit style perlasm
{ my $opcode = $AUTOLOAD; $opcode =~ s/.*:://;$opcode =~ s/_/\./;
  my $arg = pop;
    $arg = "$arg" if ($arg*1 eq $arg);
    $code .= "\t$opcode\t".join(',',$arg,reverse @_)."\n";
}

sub body_00_19 () {	# ((c^d)&b)^d
	# on start @T[0]=(c^d)&b
	return &body_20_39() if ($rx==19); $rx++;
	(
	'($a,$b,$c,$d,$e)=@V;'.
	'&rotri_w($j?7:2,$b,$b)',	# $b>>>2
	'&xor($d,@T[0],@T[0])',
	'&move($a,@T[1])',	# $b for next round

	'&ld_w(eval(4*($j&15)),$sp,$t0)',	# X[]+K xfer
	'&add_w($t0,$e,$e)',
	'&xor($c,$b,$b)',	# $c^$d for next round

	'&rotri_w(32-5,$a,$a)',
	'&add_w(@T[0],$e,$e)',
	'&and($b,@T[1],@T[1])',	# ($b&($c^$d)) for next round

	'&xor($c,$b,$b)',	# restore $b
	'&add_w($a,$e,$e);'	.'$j++; unshift(@V,pop(@V)); unshift(@T,pop(@T));'
	);
}

sub body_20_39 () {	# b^d^c
	# on entry @T[0]=b^d
	return &body_40_59() if ($rx==39); $rx++;
	(
	'($a,$b,$c,$d,$e)=@V;'.
	'&ld_w(eval(4*($j&15)),$sp,$t0)',	# X[]+K xfer
	'&add_w($t0,$e,$e)',
	'&xor	($d,@T[0],@T[0])	if($j==19);'.
	'&xor	($c,@T[0],@T[0])	if($j> 19)',	# ($b^$d^$c)
	'&move	($a,@T[1])',	# $b for next round

	'&rotri_w(32-5,$a,$a)',
	'&add_w	(@T[0],$e,$e)',
	'&xor	($c,@T[1],@T[1])	if ($j< 79)',	# $b^$d for next round

	'&rotri_w(7,$b,$b)',	# $b>>>2
	'&add_w	($a,$e,$e);'	.'$j++; unshift(@V,pop(@V)); unshift(@T,pop(@T));'
	);
}

sub body_40_59 () {	# ((b^c)&(c^d))^c
	# on entry @T[0]=(b^c), (c^=d)
	$rx++;
	(
	'($a,$b,$c,$d,$e)=@V;'.
	'&ld_w(eval(4*($j&15)),$sp,$t0)',	# X[]+K xfer
	'&add_w($t0,$e,$e)',
	'&and	($c,@T[0],@T[0])	if ($j>=40)',	# (b^c)&(c^d)
	'&xor	($d,$c,$c)		if ($j>=40)',	# restore $c

	'&rotri_w(7,$b,$b)',	# $b>>>2
	'&move	($a,@T[1])',	# $b for next round
	'&xor	($c,@T[0],@T[0])',

	'&rotri_w(32-5,$a,$a)',
	'&add_w	(@T[0],$e,$e)',
	'&xor	($c,@T[1],@T[1])	if ($j==59);'.
	'&xor	($b,@T[1],@T[1])	if ($j< 59)',	# b^c for next round

	'&xor	($c,$b,$b)	if ($j< 59)',	# c^d for next round
	'&add_w	($a,$e,$e);'	.'$j++; unshift(@V,pop(@V)); unshift(@T,pop(@T));'
	);
}


{
$Xi=4;				# reset variables
@X=map("\$vr$_",(4..7,0..3));
@Tx=map("\$vr$_",(8..10));
$j=0;
$rx=0;

my $done_lsx_label=".Ldone_lsx";

$code.=<<___;
#.type	sha1_block_data_order_lsx,\@function,3
.align	4
sha1_block_data_order_lsx:
_lsx_shortcut:
	addi.d	$sp,$sp,-64
	addi.d	$t7,$sp,0
	st.d	$s4,$sp,56
	st.d	$fp,$sp,48
	st.d	$s0,$sp,40
	st.d	$s1,$sp,32
	st.d	$s2,$sp,24
	addi.d	$sp,$sp,-64
        vldi    $vr_zero,0
___
$code.=<<___;
	addi.d		$t0,$zero,-64
	and		$sp,$sp,$t0
	move		 $ctx,$a0		# reassigned argument
	move		 $inp,$a1		# reassigned argument
	move		 $num,$a2		# reassigned argument

	slli.d		$num,$num,6
	add.d		$num,$num,$inp
	la.local	$t0,K_XX_XX
	addi.d		$K_XX_XX,$t0,64

	ld.w		$A,$ctx,0		# load context
	ld.w		$B,$ctx,4
	ld.w		$C,$ctx,8
	ld.w		$D,$ctx,12
	move		@T[0],$B		# magic seed
	ld.w		$E,$ctx,16
	move		@T[1],$C
	xor		@T[1],@T[1],$D
	and		@T[0],@T[0],@T[1]

	vld		@X[2],$K_XX_XX,64	# pbswap mask
	vld		$Kx,$K_XX_XX,-64	# K_00_19
	vld		@X[-4&7],$inp,0		# load input to %xmm[0-3]
	vld		@X[-3&7],$inp,16
	vld		@X[-2&7],$inp,32
	vld		@X[-1&7],$inp,48
	vshuf.b		@X[-4&7],$vr_zero,@X[-4&7],@X[2]	# byte swap
	addi.d		$inp,$inp,64
	vshuf.b		@X[-3&7],$vr_zero,@X[-3&7],@X[2]
	vshuf.b		@X[-2&7],$vr_zero,@X[-2&7],@X[2]
	vshuf.b		@X[-1&7],$vr_zero,@X[-1&7],@X[2]
	vadd.w		@X[0],@X[-4&7],$Kx	# add K_00_19
	vadd.w		@X[1],@X[-3&7],$Kx
	vadd.w		@X[2],@X[-2&7],$Kx
	vst		@X[0],$sp,0		# X[]+K xfer to IALU
	vst		@X[1],$sp,16
	vst		@X[2],$sp,32
	b		.Loop_lsx
___

sub Xupdate_lsx_16_31()		# recall that $Xi starts with 4
{ use integer;
  my $body = shift;
  my @insns = (&$body,&$body,&$body,&$body);	# 40 instructions
  my ($a,$b,$c,$d,$e);

	 eval(shift(@insns));
	 eval(shift(@insns));
	 &vbsrl_v(8,@X[-4&7],$vr16);	# compose "X[-14]" in "X[0]"
	 &vbsll_v(8,@X[-3&7],$vr17);
	 &vor_v($vr16,$vr17,@X[0]);

	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vadd_w(@X[-1&7],$Kx,@Tx[1]);
	 eval(shift(@insns));
	 eval(shift(@insns));
	 &vbsrl_v(4,@X[-1&7],@Tx[0]);		# "X[-3]", 3 dwords
	 eval(shift(@insns));
	 eval(shift(@insns));
	 &vxor_v(@X[-4&7],@X[0],@X[0]);		# "X[0]"^="X[-16]"
	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vxor_v(@X[-2&7],@Tx[0],@Tx[0]);	# "X[-3]"^"X[-8]"
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vxor_v(@Tx[0],@X[0],@X[0]);		# "X[0]"^="X[-3]"^"X[-8]"
	 eval(shift(@insns));
	 eval(shift(@insns));
	 &vst(eval(16*(($Xi-1)&3)),$sp,@Tx[1]);	# X[]+K xfer to IALU
	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vsrli_w(31,@X[0],@Tx[0]);
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vbsll_v(12,@X[0],@Tx[2]);		# "X[0]"<<96, extract one dword
	 &vadd_w(@X[0],@X[0],@X[0]);
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vsrli_w(30,@Tx[2],@Tx[1]);
	 &vor_v(@Tx[0],@X[0],@X[0]);		# "X[0]"<<<=1
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vslli_w(2,@Tx[2],@Tx[2]);
	 &vxor_v(@Tx[1],@X[0],@X[0]);
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vxor_v(@Tx[2],@X[0],@X[0]);		# "X[0]"^=("X[0]">>96)<<<2
	 eval(shift(@insns));
	 eval(shift(@insns));
	 &vld(eval(2*16*(($Xi)/5)-64),$K_XX_XX,$Kx)			if ($Xi%5==0);  # K_XX_XX
	 eval(shift(@insns));
	 eval(shift(@insns));


	 foreach (@insns) { eval; }	# remaining instructions [if any]

  $Xi++;	push(@X,shift(@X));	# "rotate" X[]
}

sub Xupdate_lsx_32_79()
{ use integer;
  my $body = shift;
  my @insns = (&$body,&$body,&$body,&$body);	# 32 to 44 instructions
  my ($a,$b,$c,$d,$e);

	 &vbsrl_v(8,@X[-2&7],$vr16);		# compose "X[-6]"
	 &vbsll_v(8,@X[-1&7],$vr17);
	 &vor_v($vr16,$vr17,@Tx[0]);

	 &vxor_v(@X[-4&7],@X[0],@X[0]);		# "X[0]"="X[-32]"^"X[-16]"
	 eval(shift(@insns));		# body_20_39
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));		# rol

	 &vxor_v(@X[-7&7],@X[0],@X[0]);		# "X[0]"^="X[-28]"
	 eval(shift(@insns));
	 eval(shift(@insns))	if (@insns[0] !~ /&ro[rl]/);
	 &vadd_w(@X[-1&7],$Kx,@Tx[1]);
	 &vld(eval(2*16*($Xi/5)-64),$K_XX_XX,$Kx)	if ($Xi%5==0);
	 eval(shift(@insns));		# ror
	 eval(shift(@insns));

	 &vxor_v(@Tx[0],@X[0],@X[0]);	# "X[0]"^="X[-6]"
	 eval(shift(@insns));		# body_20_39
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));		# rol

	 &vsrli_w(30,@X[0],@Tx[0]);
	 &vst(eval(16*(($Xi-1)&3)),$sp,@Tx[1]);		# X[]+K xfer to IALU
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));		# ror
	 eval(shift(@insns));

	 &vslli_w(2,@X[0],@X[0]);
	 eval(shift(@insns));		# body_20_39
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));		# rol
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));		# ror
	 eval(shift(@insns));

	 &vor_v(@Tx[0],@X[0],@X[0]);	# "X[0]"<<<=2
	 eval(shift(@insns));		# body_20_39
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));		# rol
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));		# rol
	 eval(shift(@insns));

	 foreach (@insns) { eval; }	# remaining instructions

  $Xi++;	push(@X,shift(@X));	# "rotate" X[]
}

sub Xuplast_lsx_80()
{ use integer;
  my $body = shift;
  my @insns = (&$body,&$body,&$body,&$body);	# 32 instructions
  my ($a,$b,$c,$d,$e);

	 eval(shift(@insns));
	 &vadd_w(@X[-1&7],$Kx,@Tx[1]);
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));

	 &vst(eval(16*(($Xi-1)&3)),$sp,@Tx[1]);	# X[]+K xfer IALU

	 foreach (@insns) { eval; }		# remaining instructions

	 &beq($done_lsx_label,$inp,$num);

	 &vld(64,$K_XX_XX,@X[2]);			# pbswap mask
	 &vld(-64,$K_XX_XX,$Kx);			# K_00_19
	 &vld(0,$inp,@X[-4&7]);				# load input
	 &vld(16,$inp,@X[-3&7]);
	 &vld(32,$inp,@X[-2&7]);
	 &vld(48,$inp,@X[-1&7]);
	 &vshuf_b(@X[2],@X[-4&7],$vr_zero,@X[-4&7]);	# byte swap
	 &addi_d(64,$inp,$inp);

  $Xi=0;
}

sub Xloop_lsx()
{ use integer;
  my $body = shift;
  my @insns = (&$body,&$body,&$body,&$body);	# 32 instructions
  my ($a,$b,$c,$d,$e);

	 eval(shift(@insns));
	 eval(shift(@insns));
	 &vshuf_b(@X[2],@X[($Xi-3)&7],$vr_zero,@X[($Xi-3)&7]);
	 eval(shift(@insns));
	 eval(shift(@insns));
	 &vadd_w($Kx,@X[($Xi-4)&7],@X[$Xi&7]);
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));
	 eval(shift(@insns));
	 &vst(eval(16*$Xi),$sp,@X[$Xi&7]);		# X[]+K xfer to IALU
	 eval(shift(@insns));
	 eval(shift(@insns));

	foreach (@insns) { eval; }
  $Xi++;
}

sub Xtail_lsx()
{ use integer;
  my $body = shift;
  my @insns = (&$body,&$body,&$body,&$body);	# 32 instructions
  my ($a,$b,$c,$d,$e);

	foreach (@insns) { eval; }
}

$code.=<<___;
.align	4
.Loop_lsx:
___
	&Xupdate_lsx_16_31(\&body_00_19);
	&Xupdate_lsx_16_31(\&body_00_19);
	&Xupdate_lsx_16_31(\&body_00_19);
	&Xupdate_lsx_16_31(\&body_00_19);
	&Xupdate_lsx_32_79(\&body_00_19);
	&Xupdate_lsx_32_79(\&body_20_39);
	&Xupdate_lsx_32_79(\&body_20_39);
	&Xupdate_lsx_32_79(\&body_20_39);
	&Xupdate_lsx_32_79(\&body_20_39);
	&Xupdate_lsx_32_79(\&body_20_39);
	&Xupdate_lsx_32_79(\&body_40_59);
	&Xupdate_lsx_32_79(\&body_40_59);
	&Xupdate_lsx_32_79(\&body_40_59);
	&Xupdate_lsx_32_79(\&body_40_59);
	&Xupdate_lsx_32_79(\&body_40_59);
	&Xupdate_lsx_32_79(\&body_20_39);
	&Xuplast_lsx_80(\&body_20_39);	# can jump to "done"

				$saved_j=$j; @saved_V=@V;

	&Xloop_lsx(\&body_20_39);
	&Xloop_lsx(\&body_20_39);
	&Xloop_lsx(\&body_20_39);

$code.=<<___;
	ld.w	$t0,$ctx,0		# update context
	add.w	$A,$A,$t0
	ld.w    $t0,$ctx,4
	add.w	@T[0],@T[0],$t0
	ld.w	$t0,$ctx,8
	add.w	$C,$C,$t0
	ld.w    $t0,$ctx,12
	add.w	$D,$D,$t0
	st.w	$A,$ctx,0
	ld.w	$t0,$ctx,16
	add.w	$E,$E,$t0
	st.w	@T[0],$ctx,4
	move	$B,@T[0]			# magic seed
	st.w	$C,$ctx,8
	move	@T[1],$C
	st.w	$D,$ctx,12
	xor	@T[1],@T[1],$D
	st.w	$E,$ctx,16
	and	@T[0],@T[0],@T[1]
	b	.Loop_lsx

.align	4
$done_lsx_label:
___
				$j=$saved_j; @V=@saved_V;

	&Xtail_lsx(\&body_20_39);
	&Xtail_lsx(\&body_20_39);
	&Xtail_lsx(\&body_20_39);

$code.=<<___;
	#vzeroupper

	ld.w	$t0,$ctx,0
	add.w	$A,$A,$t0			# update context
	ld.w	$t0,$ctx,4
	add.w	@T[0],@T[0],$t0
	ld.w	$t0,$ctx,8
	add.w	$C,$C,$t0
	st.w	$A,$ctx,0
	ld.w	$t0,$ctx,12
	add.w	$D,$D,$t0
	st.w	@T[0],$ctx,4
	ld.w	$t0,$ctx,16
	add.w	$E,$E,$t0
	st.w	$C,$ctx,8
	st.w	$D,$ctx,12
	st.w	$E,$ctx,16
___
$code.=<<___;
	ld.d	$s4,$t7,56
	ld.d	$fp,$t7,48
	ld.d	$s0,$t7,40
	ld.d	$s1,$t7,32
	ld.d	$s2,$t7,24
	move	$sp,$t7
	addi.d	$sp,$sp,64
.Lepilogue_lsx:
	jr	$ra
.size	sha1_block_data_order_lsx,.-sha1_block_data_order_lsx
___

}


{
use integer;
$Xi=4;					# reset variables
@X=map("\$xr$_",(4..7,0..3));
@Tx=map("\$xr$_",(8..10));
$Kx=$xr11;
$j=0;

my @ROTX=($t5,$fp,$s4,$a3,$a2,$a1);
my ($ba5,$bt0)=($s0,$a0);

my ($A,$F,$B,$C,$D,$E)=@ROTX;
my $rx=0;
my $frame=$s1;

$code.=<<___;
.align	4
sha1_block_data_order_lasx:
_lasx_shortcut:
	addi.d      $sp,$sp,-56
	addi.d      $t7,$sp,0
	st.d        $ra,$sp,48
	st.d        $fp,$sp,40
	st.d        $s0,$sp,32
	st.d        $s1,$sp,24
	st.d        $s2,$sp,16
	st.d        $s4,$sp,8
        xvldi       $xr_zero,0
	#vzeroupper
	xvxor.v		$xr0,$xr0,$xr0
	xvxor.v		$xr1,$xr0,$xr0
	xvxor.v		$xr2,$xr0,$xr0
	xvxor.v		$xr3,$xr0,$xr0
	xvxor.v		$xr4,$xr0,$xr0
	xvxor.v		$xr5,$xr0,$xr0
	xvxor.v		$xr6,$xr0,$xr0
	xvxor.v		$xr7,$xr0,$xr0
	xvxor.v		$xr8,$xr0,$xr0
	xvxor.v		$xr9,$xr0,$xr0
	xvxor.v		$xr10,$xr0,$xr0
	xvxor.v		$xr11,$xr0,$xr0
	xvxor.v		$xr12,$xr0,$xr0
	xvxor.v		$xr13,$xr0,$xr0
	xvxor.v		$xr14,$xr0,$xr0
	xvxor.v		$xr15,$xr0,$xr0
	xvxor.v		$xr16,$xr0,$xr0
	xvxor.v		$xr17,$xr0,$xr0
___
$code.=<<___;
	move		 $ctx,$a0		# reassigned argument
	move		 $inp,$a1		# reassigned argument
	move		 $num,$a2		# reassigned argument

	addi.d		$sp,$sp,-640
	slli.d		$num,$num,6
	addi.d		$frame,$inp,64
	addi.d		$t0,$zero,-128
	and		$sp,$sp,$t0
	add.d		$num,$num,$inp
	la.local	$t0,K_XX_XX
	addi.d		$K_XX_XX,$t0,64

	ld.w		$A,$ctx,0		# load context
	#cmp		$num,$frame
	#cmovae		$inp,$frame		#next or same block
	bltu		$frame,$num,1f
	move		$frame,$inp
1:
	ld.w		$F,$ctx,4
	ld.w		$C,$ctx,8
	ld.w		$D,$ctx,12
	ld.w		$E,$ctx,16
	xvld		@X[2],$K_XX_XX,64	# pbswap mask

	vld		$vr0,$inp,0
	vld		$vr1,$inp,16
	vld		$vr2,$inp,32
	vld		$vr3,$inp,48
	addi.d		$inp,$inp,64
	vld		$vr16,$frame,0
	xvpermi.q	@X[-4&7],$xr16,2
	vld		$vr16,$frame,16
	xvpermi.q	@X[-3&7],$xr16,2
	xvshuf.b 	@X[-4&7],$xr_zero,@X[-4&7],@X[2]
	vld		$vr16,$frame,32
	xvpermi.q       @X[-2&7],$xr16,2
	xvshuf.b 	@X[-3&7],$xr_zero,@X[-3&7],@X[2]
	vld		$vr16,$frame,48
	xvpermi.q	@X[-1&7],$xr16,2
	xvshuf.b 	@X[-2&7],$xr_zero,@X[-2&7],@X[2]
	xvld		$Kx,$K_XX_XX,-64	# K_00_19
	xvshuf.b 	@X[-1&7],$xr_zero,@X[-1&7],@X[2]

	xvadd.w		@X[0],@X[-4&7],$Kx	# add K_00_19
	xvadd.w  	@X[1],@X[-3&7],$Kx
	xvst		@X[0],$sp,0		# X[]+K xfer to IALU
	xvadd.w		@X[2],@X[-2&7],$Kx
	xvst		@X[1],$sp,32
	xvadd.w  	@X[3],@X[-1&7],$Kx
	xvst		@X[2],$sp,64
	xvst		@X[3],$sp,96
___
for (;$Xi<8;$Xi++) {	# Xupdate_lasx_16_31
    use integer;

	&xvbsrl_v(8,@X[-4&7],$xr16);		# compose "X[-14]" in "X[0]"
	&xvbsll_v(8,@X[-3&7],$xr17);
	&xvor_v($xr16,$xr17,@X[0]);
	&xvbsrl_v(4,@X[-1&7],@Tx[0]);		# "X[-3]", 3 dwords
	&xvxor_v(@X[-4&7],@X[0],@X[0]);		# "X[0]"^="X[-16]"
	&xvxor_v(@X[-2&7],@Tx[0],@Tx[0]);	# "X[-3]"^"X[-8]"
	&xvxor_v(@Tx[0],@X[0],@X[0]);		# "X[0]"^="X[-3]"^"X[-8]"
	&xvsrli_w(31,@X[0],@Tx[0]);
	&xvld(eval(2*16*(($Xi)/5)-64),$K_XX_XX,$Kx)		if ($Xi%5==0);	# K_XX_XX
	&xvbsll_v(12,@X[0],@Tx[2]);		# "X[0]"<<96, extract one dword
	&xvadd_w(@X[0],@X[0],@X[0]);
	&xvsrli_w(30,@Tx[2],@Tx[1]);
	&xvor_v	(@Tx[0],@X[0],@X[0]);		# "X[0]"<<<=1
	&xvslli_w(2,@Tx[2],@Tx[2]);
	&xvxor_v(@Tx[1],@X[0],@X[0]);
	&xvxor_v(@Tx[2],@X[0],@X[0]);		# "X[0]"^=("X[0]">>96)<<<2
	&xvadd_w($Kx,@X[0],@Tx[1]);
	&xvst(32*$Xi,$sp,@Tx[1]);		# X[]+K xfer to IALU

	push(@X,shift(@X));	# "rotate" X[]
}
$code.=<<___;
	addi.d	$frame,$sp,128
	b	.Loop_lasx
.align	5
.Loop_lasx:
	rotri.w	$B,$F,2
	andn	$bt0,$D,$F
	and	$F,$F,$C
	xor	$F,$F,$bt0
___
sub bodyx_00_19 () {	# 8 instructions, 3 cycles critical path
	# at start $f=(b&c)^(~b&d), $b>>>=2
	return &bodyx_20_39() if ($rx==19); $rx++;
	(
	'($a,$f,$b,$c,$d,$e)=@ROTX;'.

	'&ld_w	((32*($j/4)+4*($j%4))%256-128,$frame,$t0);'.	# e+=X[i]+K
	'&add_w	($t0,$e,$e);',
	'&addi_d(256,$frame,$frame)	if ($j%32==31);',
	'&andn	($a,$c,$bt0)',			# ~b&d for next round

	'&add_w	($e,$f,$e)',			# e+=(b&c)^(~b&d)
	'&rotri_w(27,$a,$ba5)',			# a<<<5
	'&rotri_w(2,$a,$f)',			# b>>>2 for next round
	'&and	($b,$a,$a)',			# b&c for next round

	'&add_w	($e,$ba5,$e)',			# e+=a<<<5
	'&xor	($bt0,$a,$a);'.			# f=(b&c)^(~b&d) for next round

	'unshift(@ROTX,pop(@ROTX)); $j++;'
	)
}

sub bodyx_20_39 () {	# 7 instructions, 2 cycles critical path
	# on entry $f=b^c^d, $b>>>=2
	return &bodyx_40_59() if ($rx==39); $rx++;
	(
	'($a,$f,$b,$c,$d,$e)=@ROTX;'.

	'&ld_w ((32*($j/4)+4*($j%4))%256-128,$frame,$t0);'.		# e+=X[i]+K
	'&add_w	($t0,$e,$e);',
	'&addi_d(256,$frame,$frame)	if ($j%32==31);',

	'&add_d	($f,$e,$e)',			# e+=b^c^d
	'&rotri_w(27,$a,$ba5)',			# a<<<5
	'&rotri_w(2,$a,$f)	if ($j<79)',	# b>>>2 in next round
	'&xor	($b,$a,$a)	if ($j<79)',	# b^c for next round

	'&add_w	($ba5,$e,$e)',			# e+=a<<<5
	'&xor	($c,$a,$a)	if ($j<79);'.	# f=b^c^d for next round

	'unshift(@ROTX,pop(@ROTX)); $j++;'
	)
}

sub bodyx_40_59 () {	# 10 instructions, 3 cycles critical path
	# on entry $f=((b^c)&(c^d)), $b>>>=2
	$rx++;
	(
	'($a,$f,$b,$c,$d,$e)=@ROTX;'.

	'&ld_w ((32*($j/4)+4*($j%4))%256-128,$frame,$t0);'.	# e+=X[i]+K
	'&add_w	($t0,$e,$e);',

	'&addi_d(256,$frame,$frame)	if ($j%32==31);',
	'&xor	($c,$f,$f)	if ($j>39)',	# (b^c)&(c^d)^c
	'&move	($b,$bt0)	if ($j<59)',	# count on zero latency
	'&xor	($c,$bt0,$bt0)	if ($j<59)',	# c^d for next round

	'&add_d	($e,$f,$e)',			# e+=(b^c)&(c^d)^c
	'&rotri_w(27,$a,$ba5)',			# a<<<5
	'&rotri_w(2,$a,$f)	if ($j<79)',	# b>>>2 in next round
	'&xor	($b,$a,$a)',			# b^c for next round

	'&add_w	($ba5,$e,$e)',			# e+=a<<<5
	'&and	($bt0,$a,$a)	if ($j< 59);'.	# f=(b^c)&(c^d) for next round
	'&xor	($c,$a,$a)	if ($j==59);'.	# f=b^c^d for next round

	'unshift(@ROTX,pop(@ROTX)); $j++;'
	)
}

sub Xupdate_lasx_16_31()		# recall that $Xi starts with 4
{ use integer;
  my $body = shift;
  my @insns = (&$body,&$body,&$body,&$body,&$body);	# 35 instructions
  my ($a,$b,$c,$d,$e);

	&xvbsrl_v(8,@X[-4&7],$xr16);	# compose "X[-14]" in "X[0]"
	&xvbsll_v(8,@X[-3&7],$xr17);
	&xvor_v($xr16,$xr17,@X[0]);
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvbsrl_v(4,@X[-1&7],@Tx[0]);		# "X[-3]", 3 dwords
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvxor_v(@X[-4&7],@X[0],@X[0]);		# "X[0]"^="X[-16]"
	&xvxor_v(@X[-2&7],@Tx[0],@Tx[0]);	# "X[-3]"^"X[-8]"
	eval(shift(@insns));
	eval(shift(@insns));

	&xvxor_v(@Tx[0],@X[0],@X[0]);		# "X[0]"^="X[-3]"^"X[-8]"
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvsrli_w(31,@X[0],@Tx[0]);
	&xvld(eval(2*16*(($Xi)/5)-64),$K_XX_XX,$Kx)		if ($Xi%5==0);	# K_XX_XX
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvbsll_v(12,@X[0],@Tx[2]);		# "X[0]"<<96, extract one dword
	&xvadd_w(@X[0],@X[0],@X[0]);
	eval(shift(@insns));
	eval(shift(@insns));

	&xvsrli_w(30,@Tx[2],@Tx[1]);
	&xvor_v	(@Tx[0],@X[0],@X[0]);		# "X[0]"<<<=1
	eval(shift(@insns));
	eval(shift(@insns));

	&xvslli_w(2,@Tx[2],@Tx[2]);
	&xvxor_v(@Tx[1],@X[0],@X[0]);
	eval(shift(@insns));
	eval(shift(@insns));

	&xvxor_v(@Tx[2],@X[0],@X[0]);		# "X[0]"^=("X[0]">>96)<<<2
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvadd_w($Kx,@X[0],@Tx[1]);
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));
	&xvst(32*$Xi,$sp,@Tx[1]);			# X[]+K xfer to IALU

	foreach (@insns) { eval; }	# remaining instructions [if any]

	$Xi++;
	push(@X,shift(@X));	# "rotate" X[]
}

sub Xupdate_lasx_32_79()
{ use integer;
  my $body = shift;
  my @insns = (&$body,&$body,&$body,&$body,&$body);	# 35 to 50 instructions
  my ($a,$b,$c,$d,$e);

	&xvbsrl_v(8,@X[-2&7],$xr16);		# compose "X[-6]"
	&xvbsll_v(8,@X[-1&7],$xr17);
	&xvor_v($xr16,$xr17,@Tx[0]);
	&xvxor_v(@X[-4&7],@X[0],@X[0]);		# "X[0]"="X[-32]"^"X[-16]"
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvxor_v(@X[-7&7],@X[0],@X[0]);		# "X[0]"^="X[-28]"
	&xvld(eval(2*16*($Xi/5)-64),$K_XX_XX,$Kx)	if ($Xi%5==0);
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvxor_v(@Tx[0],@X[0],@X[0]);	# "X[0]"^="X[-6]"
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvsrli_w(30,@X[0],@Tx[0]);
	&xvslli_w(2,@X[0],@X[0]);
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));   #debug

	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvor_v(@Tx[0],@X[0],@X[0]);		# "X[0]"<<<=2
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));   #  debug

	&xvadd_w($Kx,@X[0],@Tx[1]);
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));
	eval(shift(@insns));

	&xvst(32*$Xi,$sp,@Tx[1]);	# X[]+K xfer to IALU
	foreach (@insns) { eval; }	# remaining instructions

	$Xi++;
	push(@X,shift(@X));	# "rotate" X[]
}

sub Xloop_lasx()
{ use integer;
  my $body = shift;
  my @insns = (&$body,&$body,&$body,&$body,&$body);	# 32 instructions
  my ($a,$b,$c,$d,$e);

	 foreach (@insns) { eval; }
}

#&align32();
	&Xupdate_lasx_32_79(\&bodyx_00_19);
	&Xupdate_lasx_32_79(\&bodyx_00_19);
	&Xupdate_lasx_32_79(\&bodyx_00_19);
	&Xupdate_lasx_32_79(\&bodyx_00_19);

	&Xupdate_lasx_32_79(\&bodyx_20_39);
	&Xupdate_lasx_32_79(\&bodyx_20_39);
	&Xupdate_lasx_32_79(\&bodyx_20_39);
	&Xupdate_lasx_32_79(\&bodyx_20_39);

#&align32();
	&Xupdate_lasx_32_79(\&bodyx_40_59);
	&Xupdate_lasx_32_79(\&bodyx_40_59);
	&Xupdate_lasx_32_79(\&bodyx_40_59);
	&Xupdate_lasx_32_79(\&bodyx_40_59);

	&Xloop_lasx(\&bodyx_20_39);
	&Xloop_lasx(\&bodyx_20_39);
	&Xloop_lasx(\&bodyx_20_39);
	&Xloop_lasx(\&bodyx_20_39);

$code.=<<___;
	addi.d	$frame,$inp,128
	addi.d	$a0,$inp,128			# borrow $bt0
	#cmp	$num,$frame
	#cmovae	$inp,$frame
	bltu	$frame,$num,2f
	move	$frame,$inp

	# output is d-e-[a]-f-b-c => A=d,F=e,C=f,D=b,E=c
2:	ld.w	$t0,$ctx,0		# update context
	add.w	@ROTX[0],@ROTX[0],$t0
	ld.w	$t0,$ctx,4
	add.w	@ROTX[1],@ROTX[1],$t0
	ld.w	$t0,$ctx,8
	add.w  @ROTX[3],@ROTX[3],$t0
	st.w	@ROTX[0],$ctx,0
	ld.w    $t0,$ctx,12
	add.w	@ROTX[4],@ROTX[4],$t0
	st.w	@ROTX[1],$ctx,4
	move	$A,@ROTX[0]			# A=d
	ld.w	$t0,$ctx,16
	add.w  @ROTX[5],@ROTX[5],$t0
	move	$ba5,@ROTX[3]
	st.w	@ROTX[3],$ctx,8
	move	$D,@ROTX[4]			# D=b
	 #xchg	@ROTX[5],$F
	st.w	@ROTX[4],$ctx,12
	move	$F,@ROTX[1]			# F=e
	st.w	@ROTX[5],$ctx,16
	#mov	$F,16($ctx)
	move	$E,@ROTX[5]			# E=c
	move	$C,$ba5				# C=f
	 #xchg	$F,$E				# E=c, F=e

	beq	$num,$inp,.Ldone_lasx
___

$Xi=4;				# reset variables
@X=map("\$xr$_",(4..7,0..3));

$code.=<<___;
	xvld	@X[2],$K_XX_XX,64		# pbswap mask
	bltu	$num,$a0,.Last_lasx		# borrowed $bt0

	vld		$vr0,$a0,-64		# low part of @X[-4&7]
	vld		$vr1,$a0,-48
	vld		$vr2,$a0,-32
	vld		$vr3,$a0,-16
	vld		$vr16,$frame,0
	xvpermi.q	@X[-4&7],$xr16,2
	vld		$vr16,$frame,16
	xvpermi.q	@X[-3&7],$xr16,2
	vld		$vr16,$frame,32
	xvpermi.q	@X[-2&7],$xr16,2
	vld		$vr16,$frame,48
	xvpermi.q	@X[-1&7],$xr16,2
	b		.Last_lasx

.align	5
.Last_lasx:
	addi.d		$frame,$sp,144
	rotri.w		$B,$F,2
	andn		$bt0,$D,$F
	and		$F,$F,$C
	xor		$F,$F,$bt0
	addi.d		$inp,$inp,128
___
	$rx=$j=0;	@ROTX=($A,$F,$B,$C,$D,$E);

	&Xloop_lasx(\&bodyx_00_19);
	&Xloop_lasx(\&bodyx_00_19);
	&Xloop_lasx(\&bodyx_00_19);
	&Xloop_lasx(\&bodyx_00_19);

	&Xloop_lasx(\&bodyx_20_39);
	&xvld(-64,$K_XX_XX,$Kx);		# K_00_19
	&xvshuf_b(@X[2],@X[-4&7],$xr_zero,@X[-4&7]);	# byte swap
	&Xloop_lasx(\&bodyx_20_39);
	&xvshuf_b(@X[2],@X[-3&7],$xr_zero,@X[-3&7]);
	&xvadd_w($Kx,@X[-4&7],@Tx[0]);		# add K_00_19
	&Xloop_lasx(\&bodyx_20_39);
	&xvst(0,$sp,@Tx[0]);
	&xvshuf_b(@X[2],@X[-2&7],$xr_zero,@X[-2&7]);
	&xvadd_w($Kx,@X[-3&7],@Tx[1]);
	&Xloop_lasx(\&bodyx_20_39);
	&xvst(32,$sp,@Tx[1]);
	&xvshuf_b(@X[2],@X[-1&7],$xr_zero,@X[-1&7]);
	&xvadd_w($Kx,@X[-2&7],@X[2]);

	&Xloop_lasx(\&bodyx_40_59);
#&align32	();
	&xvst(64,$sp,@X[2]);
	&xvadd_w($Kx,@X[-1&7],@X[3]);
	&Xloop_lasx(\&bodyx_40_59);
	&xvst(96,$sp,@X[3]);
	&Xloop_lasx(\&bodyx_40_59);
	&Xupdate_lasx_16_31(\&bodyx_40_59);

	&Xupdate_lasx_16_31(\&bodyx_20_39);
	&Xupdate_lasx_16_31(\&bodyx_20_39);
	&Xupdate_lasx_16_31(\&bodyx_20_39);
	&Xloop_lasx(\&bodyx_20_39);

$code.=<<___;
	addi.d	$frame,$sp,128

	# output is d-e-[a]-f-b-c => A=d,F=e,C=f,D=b,E=c
	ld.w	$t0,$ctx,0		# update context
	add.w	@ROTX[0],@ROTX[0],$t0
	ld.w    $t0,$ctx,4
	add.w	@ROTX[1],@ROTX[1],$t0
	ld.w    $t0,$ctx,8
	add.w   @ROTX[3],@ROTX[3],$t0
	st.w	@ROTX[0],$ctx,0
	ld.w 	$t0,$ctx,12
	add.w	@ROTX[4],@ROTX[4],$t0
	st.w	@ROTX[1],$ctx,4
	move	$A,@ROTX[0]			# A=d
	ld.w	$t0,$ctx,16
	add.w	@ROTX[5],@ROTX[5],$t0
	move	$ba5,@ROTX[3]
	st.w	@ROTX[3],$ctx,8
	move	$D,@ROTX[4]			# D=b
	 #xchg	@ROTX[5],$F			# F=c, C=f
	st.w	@ROTX[4],$ctx,12
	move	$F,@ROTX[1]			# F=e
	st.w	@ROTX[5],$ctx,16
	#mov	$F,16($ctx)
	move	$E,@ROTX[5]			# E=c
	move	$C,$ba5				# C=f

	bgeu	$num,$inp,.Loop_lasx

.Ldone_lasx:
	#vzeroupper
	xvxor.v		$xr0,$xr0,$xr0
	xvxor.v		$xr1,$xr0,$xr0
	xvxor.v		$xr2,$xr0,$xr0
	xvxor.v		$xr3,$xr0,$xr0
	xvxor.v		$xr4,$xr0,$xr0
	xvxor.v		$xr5,$xr0,$xr0
	xvxor.v		$xr6,$xr0,$xr0
	xvxor.v		$xr7,$xr0,$xr0
	xvxor.v		$xr8,$xr0,$xr0
	xvxor.v		$xr9,$xr0,$xr0
	xvxor.v		$xr10,$xr0,$xr0
	xvxor.v		$xr11,$xr0,$xr0
	xvxor.v		$xr12,$xr0,$xr0
	xvxor.v		$xr13,$xr0,$xr0
	xvxor.v		$xr14,$xr0,$xr0
	xvxor.v		$xr15,$xr0,$xr0
	xvxor.v		$xr16,$xr0,$xr0
	xvxor.v		$xr17,$xr0,$xr0
	move        $sp,$t7
	ld.d        $ra,$sp,48
	ld.d        $fp,$sp,40
	ld.d        $s0,$sp,32
	ld.d        $s1,$sp,24
	ld.d        $s2,$sp,16
	ld.d        $s4,$sp,8
	addi.d      $sp,$sp,56
	jirl        $zero,$ra,0
___
$code.=<<___;
.Lepilogue_lasx:

.size	sha1_block_data_order_lasx,.-sha1_block_data_order_lasx
___
}

$code.=<<___;
.align	6
K_XX_XX:
.long	0x5a827999,0x5a827999,0x5a827999,0x5a827999	# K_00_19
.long	0x5a827999,0x5a827999,0x5a827999,0x5a827999	# K_00_19
.long	0x6ed9eba1,0x6ed9eba1,0x6ed9eba1,0x6ed9eba1	# K_20_39
.long	0x6ed9eba1,0x6ed9eba1,0x6ed9eba1,0x6ed9eba1	# K_20_39
.long	0x8f1bbcdc,0x8f1bbcdc,0x8f1bbcdc,0x8f1bbcdc	# K_40_59
.long	0x8f1bbcdc,0x8f1bbcdc,0x8f1bbcdc,0x8f1bbcdc	# K_40_59
.long	0xca62c1d6,0xca62c1d6,0xca62c1d6,0xca62c1d6	# K_60_79
.long	0xca62c1d6,0xca62c1d6,0xca62c1d6,0xca62c1d6	# K_60_79
.long	0x00010203,0x04050607,0x08090a0b,0x0c0d0e0f	# pbswap mask
.long	0x00010203,0x04050607,0x08090a0b,0x0c0d0e0f	# pbswap mask
.byte	0xf,0xe,0xd,0xc,0xb,0xa,0x9,0x8,0x7,0x6,0x5,0x4,0x3,0x2,0x1,0x0
___
}}}

{{{
my @X=map("\$r$_",(8..15,23..31));	# a4-a7,s0-s11

my $ctx=$a0;
my $inp=$a1;
my $num=$a2;
my $A="\$r19";
my $B="\$r17";
my $C="\$r18";
my $D="\$r7";
my $E="\$r20";
my @V=($A,$B,$C,$D,$E);
my $t0="\$r16";
my $t1=$num;
my $t2="\$r22";

sub BODY_00_14 {
my ($i,$a,$b,$c,$d,$e)=@_;
my $j=$i+1;
$code.=<<___;
	revb.2h	@X[$i],@X[$i]	# byte swap($i)
	rotri.w	@X[$i],@X[$i],16

___
$code.=<<___;
	add.w	$e,$e,$ra		# $i
	xor	$t0,$c,$d
	rotri.w	$t1,$a,27
	and	$t0,$t0,$b
	add.w	$e,$e,$t1
	ld.w	@X[$j],$inp,$j*4
	xor	$t0,$t0,$d
	add.w	$e,$e,@X[$i]
	rotri.w	$b,$b,2
	add.w	$e,$e,$t0
___
}

sub BODY_15_19 {
my ($i,$a,$b,$c,$d,$e)=@_;
my $j=$i+1;

$code.=<<___	if ($i==15);
	revb.2h @X[$i],@X[$i]   # byte swap($i)
	rotri.w @X[$i],@X[$i],16

___

$code.=<<___;
	add.w	$e,$e,$ra		# $i
	xor	@X[$j%16],@X[$j%16],@X[($j+2)%16]
	xor	$t0,$c,$d
	rotri.w	$t1,$a,27
	xor	@X[$j%16],@X[$j%16],@X[($j+8)%16]
	and	$t0,$t0,$b
	add.w	$e,$e,$t1
	xor	@X[$j%16],@X[$j%16],@X[($j+13)%16]
	xor	$t0,$t0,$d
	add.w	$e,$e,@X[$i%16]
	rotri.w	@X[$j%16],@X[$j%16],31
	rotri.w	$b,$b,2
	add.w	$e,$e,$t0

___
}

sub BODY_20_39 {
my ($i,$a,$b,$c,$d,$e)=@_;
my $j=$i+1;
$code.=<<___ if ($i<79);
	xor	@X[$j%16],@X[$j%16],@X[($j+2)%16]
	add.w	$e,$e,$ra		# $i
	rotri.w	$t1,$a,27
	xor	@X[$j%16],@X[$j%16],@X[($j+8)%16]
	xor	$t0,$c,$d
	add.w	$e,$e,$t1
	xor	@X[$j%16],@X[$j%16],@X[($j+13)%16]
	xor	$t0,$t0,$b
	add.w	$e,$e,@X[$i%16]
	rotri.w	@X[$j%16],@X[$j%16],31
	rotri.w	$b,$b,2
	add.w	$e,$e,$t0

___
$code.=<<___ if ($i==79);
	ld.w	@X[0],$ctx,0
	add.w	$e,$e,$ra		# $i
	ld.w	@X[1],$ctx,4
	rotri.w	$t1,$a,27
	ld.w	@X[2],$ctx,8
	xor	$t0,$c,$d
	add.w	$e,$e,$t1
	ld.w	@X[3],$ctx,12
	xor	$t0,$t0,$b
	add.w	$e,$e,@X[$i%16]
	ld.w	@X[4],$ctx,16
	rotri.w	$b,$b,2
	add.w	$e,$e,$t0

___
}

sub BODY_40_59 {
my ($i,$a,$b,$c,$d,$e)=@_;
my $j=$i+1;
$code.=<<___ if ($i<79);
	add.w	$e,$e,$ra		# $i
	and	$t0,$c,$d
	xor	@X[$j%16],@X[$j%16],@X[($j+2)%16]
	rotri.w	$t1,$a,27
	add.w	$e,$e,$t0
	xor	@X[$j%16],@X[$j%16],@X[($j+8)%16]
	xor	$t0,$c,$d
	add.w	$e,$e,$t1
	xor	@X[$j%16],@X[$j%16],@X[($j+13)%16]
	and	$t0,$t0,$b
	add.w   $e,$e,@X[$i%16]
	rotri.w @X[$j%16],@X[$j%16],31
	rotri.w $b,$b,2
	add.w   $e,$e,$t0

___
}

$code.=<<___;

.align  5
sha1_block_data_order_la:
_la_shortcut:
	addi.d  $sp,$sp,-16*$SZREG
	$REG_S	$ra,$sp,10*$SZREG
	$REG_S	$fp,$sp,9*$SZREG
	$REG_S	$s7,$sp,8*$SZREG
	$REG_S	$s6,$sp,7*$SZREG
	$REG_S	$s5,$sp,6*$SZREG
	$REG_S	$s4,$sp,5*$SZREG
	$REG_S	$s3,$sp,4*$SZREG
	$REG_S	$s2,$sp,3*$SZREG
	$REG_S	$s1,$sp,2*$SZREG
	$REG_S	$s0,$sp,1*$SZREG
___
$code.=<<___;
	slli.d  $num,$num,6
	add.d   $num,$num,$inp
	$REG_S	$num,$sp,0
	ld.w	$A,$ctx,0
	ld.w	$B,$ctx,4
	ld.w	$C,$ctx,8
	ld.w	$D,$ctx,12
	ld.w	$E,$ctx,16
	b       .Loop

.Loop:
	li.d    $ra,0x5a827999
	ld.w	@X[0],$inp,0
___
for ($i=0;$i<15;$i++)	{ &BODY_00_14($i,@V); unshift(@V,pop(@V)); }
for (;$i<20;$i++)	{ &BODY_15_19($i,@V); unshift(@V,pop(@V)); }
$code.=<<___;
	li.d    $ra,0x6ed9eba1
___
for (;$i<40;$i++)	{ &BODY_20_39($i,@V); unshift(@V,pop(@V)); }
$code.=<<___;
	li.d    $ra,0x8f1bbcdc
___
for (;$i<60;$i++)	{ &BODY_40_59($i,@V); unshift(@V,pop(@V)); }
$code.=<<___;
	li.d	$ra,0xca62c1d6
___
for (;$i<80;$i++)	{ &BODY_20_39($i,@V); unshift(@V,pop(@V)); }
$code.=<<___;
	addi.d  $inp,$inp,64
	$REG_L	$num,$sp,0

	add.w	$A,$A,$X[0]
	add.w	$B,$B,$X[1]
	st.w	$A,$ctx,0
	add.w	$C,$C,$X[2]
	add.w	$D,$D,$X[3]
	st.w	$B,$ctx,4
	add.w	$E,$E,$X[4]
	st.w	$C,$ctx,8
	st.w	$D,$ctx,12
	st.w	$E,$ctx,16
	bne	$inp,$num,.Loop

	$REG_L	$ra,$sp,10*$SZREG
	$REG_L	$fp,$sp,9*$SZREG
	$REG_L	$s7,$sp,8*$SZREG
	$REG_L	$s6,$sp,7*$SZREG
	$REG_L	$s5,$sp,6*$SZREG
	$REG_L	$s4,$sp,5*$SZREG
	$REG_L	$s3,$sp,4*$SZREG
	$REG_L	$s2,$sp,3*$SZREG
	$REG_L	$s1,$sp,2*$SZREG
	$REG_L	$s0,$sp,1*$SZREG
___
$code.=<<___;
	addi.d  $sp,$sp,16*$SZREG
	jr      $ra

___

}}}

$code.=<<___;
.asciz	"SHA1 block transform for LoongArch64, CRYPTOGAMS by <appro\@openssl.org>"
.align	6
___

$code =~ s/\`([^\`]*)\`/eval($1)/gem;

print $code;

close STDOUT or die "error closing STDOUT: $!";
