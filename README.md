# CS:APP Bomb Lab: รายงานการปลดชนวนระเบิด

**วิชา 204437 ความปลอดภัยระบบคอมพิวเตอร์** · รหัสนักศึกษา 6710504328

รายงานนี้อธิบายการวิเคราะห์โปรแกรม `bomb` (CS:APP Bomb Lab ของ Carnegie Mellon University รุ่น x86-64 สำหรับ self-study) ด้วย GDB และเครื่องมือ Reverse Engineering พื้นฐาน เพื่อหาข้อมูลนำเข้าที่ถูกต้องของทั้ง 6 ด่าน แต่ละด่านแสดงแนวคิดในการอ่าน Assembly เงื่อนไขที่ต้องทำให้เป็นจริง คำสั่ง GDB ที่ใช้จริงพร้อมผลลัพธ์ และเหตุผลที่คำตอบผ่าน

## สรุปคำตอบ

| ด่าน | สิ่งที่ด่านตรวจ | คำตอบ |
|---|---|---|
| Phase 1 | เปรียบเทียบสตริงกับค่าคงที่ในหน่วยความจำ | `Border relations with Canada have never been better.` |
| Phase 2 | ตัวเลข 6 ตัว แต่ละตัวเป็น 2 เท่าของตัวก่อนหน้า | `1 2 4 8 16 32` |
| Phase 3 | switch ด้วย jump table: ตัวเลขตัวที่ 2 ต้องตรงกับค่าของ case | `0 207` |
| Phase 4 | ฟังก์ชันเรียกตัวเอง (binary search) ต้องคืนค่า 0 | `7 0` |
| Phase 5 | แปลงตัวอักษร 6 ตัวผ่านตาราง ให้ได้คำว่า `flyers` | `ionefg` |
| Phase 6 | เรียง linked list ของ node จากค่ามากไปน้อย | `4 3 2 1 6 5` |
| Secret Phase | ด่านลับ ค้นหาใน binary search tree ให้ได้ค่า 2 | `22` (เปิดด่านด้วย `7 0 DrEvil` ใน Phase 4) |

ไฟล์ [`solution.txt`](solution.txt) เก็บคำตอบบรรทัดละด่าน (รวมด่านลับ)

## สภาพแวดล้อมและวิธีทดสอบ

- Linux x86-64 บน GitHub Codespaces, ใช้ `gcc`, `gdb`, `objdump`, `strings`, `nm`
- ตรวจไฟล์ก่อนเริ่ม:

```
$ file bomb
bomb: ELF 64-bit LSB executable, x86-64, version 1 (SYSV), dynamically linked, interpreter /lib64/ld-linux-x86-64.so.2, for GNU/Linux 2.6.24, BuildID[sha1]=11c83ac9c51d3036cf2669235060f17e2cd0400b, with debug_info, not stripped
```

- ทดสอบคำตอบทั้งหมด:

```
chmod +x bomb
./bomb solution.txt
```

> หมายเหตุ: แอดเดรสบน stack (เช่น `0x7fffffffaad0`) ที่แสดงใน GDB อาจต่างกันในแต่ละเครื่อง แต่แอดเดรสของโค้ดและข้อมูล (`0x40xxxx`, `0x60xxxx`) คงที่ เพราะไฟล์นี้ไม่ใช่ PIE

## แนวทางการวิเคราะห์โดยรวม

1. **สำรวจก่อนรัน:** `nm bomb` แสดงชื่อฟังก์ชัน `phase_1` ถึง `phase_6`, `explode_bomb`, `func4`, `fun7`, `secret_phase` และ `strings bomb` แสดงสตริงที่น่าสนใจ เช่น `%d %d`, `DrEvil`, `flyers` ส่วน `bomb.c` บอกว่า `main` อ่านทีละบรรทัดแล้วส่งให้ `phase_N(input)`
2. **กันระเบิดไว้ก่อน:** ตั้ง `break explode_bomb` ทุกครั้ง ถ้าคำตอบผิด โปรแกรมจะหยุดก่อนระเบิด แล้วใช้ `kill` เพื่อเริ่มใหม่ได้
3. **อ่าน Assembly ตาม calling convention ของ x86-64:** อาร์กิวเมนต์ตัวที่ 1 ถึง 6 อยู่ใน `%rdi, %rsi, %rdx, %rcx, %r8, %r9` ค่าที่คืนอยู่ใน `%rax/%eax` ดังนั้น `phase_N` ได้สตริงที่ผู้ใช้พิมพ์ใน `%rdi`
4. **หาว่าอินพุตมีรูปแบบอย่างไร:** ด่านที่เรียก `sscanf` จะส่งสตริงรูปแบบไว้ใน `%esi` ใช้ `x/s` อ่านได้ทันที
5. **หาเงื่อนไขที่ไม่ทำให้ไปถึง `call explode_bomb`:** ไล่ดูทุก `cmp`/`test` ที่อยู่ก่อนการกระโดดข้าม `explode_bomb` แล้วใช้ breakpoint กับ `x`, `p`, `info registers` ยืนยันค่าจริงระหว่างรัน

---

## Phase 1

### แนวคิดและการวิเคราะห์ Assembly

```
Dump of assembler code for function phase_1:
   0x0000000000400ee0 <+0>:	sub    $0x8,%rsp
   0x0000000000400ee4 <+4>:	mov    $0x402400,%esi
   0x0000000000400ee9 <+9>:	call   0x401338 <strings_not_equal>
   0x0000000000400eee <+14>:	test   %eax,%eax
   0x0000000000400ef0 <+16>:	je     0x400ef7 <phase_1+23>
   0x0000000000400ef2 <+18>:	call   0x40143a <explode_bomb>
   0x0000000000400ef7 <+23>:	add    $0x8,%rsp
   0x0000000000400efb <+27>:	ret
End of assembler dump.
```

- `mov $0x402400,%esi` ใส่แอดเดรสของสตริงคงที่ไว้เป็นอาร์กิวเมนต์ตัวที่ 2 ส่วนอาร์กิวเมนต์ตัวที่ 1 (`%rdi`) คือสตริงที่เราพิมพ์
- `strings_not_equal(input, 0x402400)` คืนค่า 0 เมื่อสองสตริงเท่ากัน
- `test %eax,%eax` แล้ว `je` กระโดดข้าม `explode_bomb` เมื่อผลเป็น 0

**เงื่อนไข:** สตริงที่ป้อนต้องเหมือนกับสตริงที่แอดเดรส `0x402400` ทุกตัวอักษร

### คำสั่ง GDB ที่ใช้และผลลัพธ์

```
(gdb) break explode_bomb
Breakpoint 1 at 0x40143a
(gdb) break phase_1
Breakpoint 2 at 0x400ee0
(gdb) run solution.txt
Breakpoint 2, 0x0000000000400ee0 in phase_1 ()
(gdb) disassemble phase_1
   ... (ตามด้านบน)
(gdb) x/s 0x402400
0x402400:	"Border relations with Canada have never been better."
(gdb) x/s $rdi
0x603780 <input_strings>:	"Border relations with Canada have never been better."
```

- `x/s 0x402400` อ่านสตริงคงที่ที่โปรแกรมใช้เทียบ จึงได้คำตอบโดยตรง
- `x/s $rdi` ยืนยันว่าสตริงที่ป้อนเข้า `phase_1` ตรงกับสตริงคงที่ทุกตัว

### คำตอบและผลการทดสอบ

```
Border relations with Canada have never been better.
```

`strings_not_equal` คืนค่า 0 จึงไม่เรียก `explode_bomb` โปรแกรมพิมพ์ `Phase 1 defused. How about the next one?`

---

## Phase 2

### แนวคิดและการวิเคราะห์ Assembly

```
Dump of assembler code for function phase_2:
   0x0000000000400efc <+0>:	push   %rbp
   0x0000000000400efd <+1>:	push   %rbx
   0x0000000000400efe <+2>:	sub    $0x28,%rsp
   0x0000000000400f02 <+6>:	mov    %rsp,%rsi
   0x0000000000400f05 <+9>:	call   0x40145c <read_six_numbers>
   0x0000000000400f0a <+14>:	cmpl   $0x1,(%rsp)
   0x0000000000400f0e <+18>:	je     0x400f30 <phase_2+52>
   0x0000000000400f10 <+20>:	call   0x40143a <explode_bomb>
   0x0000000000400f15 <+25>:	jmp    0x400f30 <phase_2+52>
   0x0000000000400f17 <+27>:	mov    -0x4(%rbx),%eax
   0x0000000000400f1a <+30>:	add    %eax,%eax
   0x0000000000400f1c <+32>:	cmp    %eax,(%rbx)
   0x0000000000400f1e <+34>:	je     0x400f25 <phase_2+41>
   0x0000000000400f20 <+36>:	call   0x40143a <explode_bomb>
   0x0000000000400f25 <+41>:	add    $0x4,%rbx
   0x0000000000400f29 <+45>:	cmp    %rbp,%rbx
   0x0000000000400f2c <+48>:	jne    0x400f17 <phase_2+27>
   0x0000000000400f2e <+50>:	jmp    0x400f3c <phase_2+64>
   0x0000000000400f30 <+52>:	lea    0x4(%rsp),%rbx
   0x0000000000400f35 <+57>:	lea    0x18(%rsp),%rbp
   0x0000000000400f3a <+62>:	jmp    0x400f17 <phase_2+27>
   0x0000000000400f3c <+64>:	add    $0x28,%rsp
   0x0000000000400f40 <+68>:	pop    %rbx
   0x0000000000400f41 <+69>:	pop    %rbp
   0x0000000000400f42 <+70>:	ret
End of assembler dump.
```

ฟังก์ชันช่วย `read_six_numbers` เรียก `sscanf(input, "%d %d %d %d %d %d", ...)` เก็บตัวเลข 6 ตัวลงบน stack ที่ `(%rsp)` ถึง `0x14(%rsp)` ถ้าอ่านได้ไม่ถึง 6 ตัว (`cmp $0x5,%eax; jg`) จะระเบิด

สมมติให้ตัวเลขเป็น `a[0..5]`:

- `cmpl $0x1,(%rsp)` บังคับว่า `a[0] == 1`
- `%rbx` เริ่มที่ `&a[1]` และ `%rbp` คือ `&a[6]` (จุดสิ้นสุด)
- ในลูป `mov -0x4(%rbx),%eax; add %eax,%eax; cmp %eax,(%rbx)` คือ `a[i] == 2 * a[i-1]`

เขียนเป็นภาษา C ได้ว่า

```c
if (a[0] != 1) explode_bomb();
for (int i = 1; i < 6; i++)
    if (a[i] != 2 * a[i-1]) explode_bomb();
```

**เงื่อนไข:** เริ่มที่ 1 และแต่ละตัวเป็นสองเท่าของตัวก่อนหน้า จึงได้ 1, 2, 4, 8, 16, 32

### คำสั่ง GDB ที่ใช้และผลลัพธ์

```
(gdb) break explode_bomb
(gdb) break *0x400f0a            # หลัง read_six_numbers คืนค่า
(gdb) run solution.txt
Breakpoint 3, 0x0000000000400f0a in phase_2 ()
(gdb) x/s 0x4025c3
0x4025c3:	"%d %d %d %d %d %d"
(gdb) x/6dw $rsp
0x7fffffffaad0:	1	2	4	8
0x7fffffffaae0:	16	32
```

- `x/s 0x4025c3` คือสตริงรูปแบบที่ `read_six_numbers` ส่งให้ `sscanf` ยืนยันว่าต้องป้อนตัวเลข 6 ตัว
- `x/6dw $rsp` แสดง array 6 ตัว (word ละ 4 Bytes) ที่อ่านได้ ตรงกับลำดับที่ลูปตรวจ

### คำตอบและผลการทดสอบ

```
1 2 4 8 16 32
```

ผ่านทั้งการตรวจ `a[0] == 1` และการตรวจในลูปทั้ง 5 รอบ โปรแกรมพิมพ์ `That's number 2.  Keep going!`

---

## Phase 3

### แนวคิดและการวิเคราะห์ Assembly

```
Dump of assembler code for function phase_3:
   0x0000000000400f43 <+0>:	sub    $0x18,%rsp
   0x0000000000400f47 <+4>:	lea    0xc(%rsp),%rcx
   0x0000000000400f4c <+9>:	lea    0x8(%rsp),%rdx
   0x0000000000400f51 <+14>:	mov    $0x4025cf,%esi
   0x0000000000400f56 <+19>:	mov    $0x0,%eax
   0x0000000000400f5b <+24>:	call   0x400bf0 <__isoc99_sscanf@plt>
   0x0000000000400f60 <+29>:	cmp    $0x1,%eax
   0x0000000000400f63 <+32>:	jg     0x400f6a <phase_3+39>
   0x0000000000400f65 <+34>:	call   0x40143a <explode_bomb>
   0x0000000000400f6a <+39>:	cmpl   $0x7,0x8(%rsp)
   0x0000000000400f6f <+44>:	ja     0x400fad <phase_3+106>
   0x0000000000400f71 <+46>:	mov    0x8(%rsp),%eax
   0x0000000000400f75 <+50>:	jmp    *0x402470(,%rax,8)
   0x0000000000400f7c <+57>:	mov    $0xcf,%eax
   0x0000000000400f81 <+62>:	jmp    0x400fbe <phase_3+123>
   0x0000000000400f83 <+64>:	mov    $0x2c3,%eax
   0x0000000000400f88 <+69>:	jmp    0x400fbe <phase_3+123>
   0x0000000000400f8a <+71>:	mov    $0x100,%eax
   0x0000000000400f8f <+76>:	jmp    0x400fbe <phase_3+123>
   0x0000000000400f91 <+78>:	mov    $0x185,%eax
   0x0000000000400f96 <+83>:	jmp    0x400fbe <phase_3+123>
   0x0000000000400f98 <+85>:	mov    $0xce,%eax
   0x0000000000400f9d <+90>:	jmp    0x400fbe <phase_3+123>
   0x0000000000400f9f <+92>:	mov    $0x2aa,%eax
   0x0000000000400fa4 <+97>:	jmp    0x400fbe <phase_3+123>
   0x0000000000400fa6 <+99>:	mov    $0x147,%eax
   0x0000000000400fab <+104>:	jmp    0x400fbe <phase_3+123>
   0x0000000000400fad <+106>:	call   0x40143a <explode_bomb>
   0x0000000000400fb2 <+111>:	mov    $0x0,%eax
   0x0000000000400fb7 <+116>:	jmp    0x400fbe <phase_3+123>
   0x0000000000400fb9 <+118>:	mov    $0x137,%eax
   0x0000000000400fbe <+123>:	cmp    0xc(%rsp),%eax
   0x0000000000400fc2 <+127>:	je     0x400fc9 <phase_3+134>
   0x0000000000400fc4 <+129>:	call   0x40143a <explode_bomb>
   0x0000000000400fc9 <+134>:	add    $0x18,%rsp
   0x0000000000400fcd <+138>:	ret
End of assembler dump.
```

- `sscanf(input, "%d %d", &x, &y)` โดย `x` อยู่ที่ `0x8(%rsp)` และ `y` อยู่ที่ `0xc(%rsp)` ต้องอ่านได้มากกว่า 1 ตัว
- `cmpl $0x7,0x8(%rsp); ja` เป็นการเทียบแบบ unsigned ดังนั้น `x` ต้องอยู่ในช่วง 0 ถึง 7 (ค่าติดลบจะกลายเป็นเลขบวกที่มากมากและระเบิด)
- `jmp *0x402470(,%rax,8)` คือ **switch statement ที่คอมไพล์เป็น jump table**: อ่านแอดเดรสปลายทางจากตารางที่ `0x402470 + 8*x`
- แต่ละ case ตั้งค่า `%eax` เป็นค่าคงที่ แล้วไปที่ `cmp 0xc(%rsp),%eax` ซึ่งต้องเท่ากับ `y`

นำแอดเดรสใน jump table มาจับคู่กับ case ได้ตารางนี้

| x | แอดเดรสใน jump table | คำสั่งที่ปลายทาง | y ที่ต้องป้อน |
|---|---|---|---|
| 0 | `0x400f7c` | `mov $0xcf,%eax` | 207 |
| 1 | `0x400fb9` | `mov $0x137,%eax` | 311 |
| 2 | `0x400f83` | `mov $0x2c3,%eax` | 707 |
| 3 | `0x400f8a` | `mov $0x100,%eax` | 256 |
| 4 | `0x400f91` | `mov $0x185,%eax` | 389 |
| 5 | `0x400f98` | `mov $0xce,%eax` | 206 |
| 6 | `0x400f9f` | `mov $0x2aa,%eax` | 682 |
| 7 | `0x400fa6` | `mov $0x147,%eax` | 327 |

**เงื่อนไข:** `0 <= x <= 7` และ `y` ต้องเท่ากับค่าของ case `x` คู่ใดในตารางก็ผ่าน เลือกใช้ `0 207`

### คำสั่ง GDB ที่ใช้และผลลัพธ์

```
(gdb) break explode_bomb
(gdb) break *0x400f6a            # หลัง sscanf
(gdb) break *0x400fbe            # จุดเปรียบเทียบ y
(gdb) run solution.txt
Breakpoint 3, 0x0000000000400f6a in phase_3 ()
(gdb) x/s 0x4025cf
0x4025cf:	"%d %d"
(gdb) p $eax
$1 = 2
(gdb) x/2dw $rsp+8
0x7fffffffaaf8:	0	207
(gdb) x/8gx 0x402470
0x402470:	0x0000000000400f7c	0x0000000000400fb9
0x402480:	0x0000000000400f83	0x0000000000400f8a
0x402490:	0x0000000000400f91	0x0000000000400f98
0x4024a0:	0x0000000000400f9f	0x0000000000400fa6
(gdb) continue
Breakpoint 4, 0x0000000000400fbe in phase_3 ()
(gdb) p $eax
$2 = 207
(gdb) p/x $eax
$3 = 0xcf
(gdb) x/dw $rsp+0xc
0x7fffffffaafc:	207
```

- `p $eax = 2` คือ `sscanf` อ่านได้ 2 ค่า และ `x/2dw $rsp+8` ยืนยันว่า `x = 0`, `y = 207`
- `x/8gx 0x402470` อ่าน jump table ทั้ง 8 ช่อง ใช้สร้างตารางด้านบน
- ที่จุดเปรียบเทียบ `%eax = 207 (0xcf)` เท่ากับ `y` ในหน่วยความจำ จึงไม่ระเบิด

### คำตอบและผลการทดสอบ

```
0 207
```

โปรแกรมพิมพ์ `Halfway there!` และได้ทดลองคู่อื่นเพิ่ม: `1 311` ผ่านเช่นกัน ส่วน `0 208` ระเบิด (`BOOM!!!`) ตรงตามการวิเคราะห์

---

## Phase 4

### แนวคิดและการวิเคราะห์ Assembly

```
Dump of assembler code for function phase_4:
   0x000000000040100c <+0>:	sub    $0x18,%rsp
   0x0000000000401010 <+4>:	lea    0xc(%rsp),%rcx
   0x0000000000401015 <+9>:	lea    0x8(%rsp),%rdx
   0x000000000040101a <+14>:	mov    $0x4025cf,%esi
   0x000000000040101f <+19>:	mov    $0x0,%eax
   0x0000000000401024 <+24>:	call   0x400bf0 <__isoc99_sscanf@plt>
   0x0000000000401029 <+29>:	cmp    $0x2,%eax
   0x000000000040102c <+32>:	jne    0x401035 <phase_4+41>
   0x000000000040102e <+34>:	cmpl   $0xe,0x8(%rsp)
   0x0000000000401033 <+39>:	jbe    0x40103a <phase_4+46>
   0x0000000000401035 <+41>:	call   0x40143a <explode_bomb>
   0x000000000040103a <+46>:	mov    $0xe,%edx
   0x000000000040103f <+51>:	mov    $0x0,%esi
   0x0000000000401044 <+56>:	mov    0x8(%rsp),%edi
   0x0000000000401048 <+60>:	call   0x400fce <func4>
   0x000000000040104d <+65>:	test   %eax,%eax
   0x000000000040104f <+67>:	jne    0x401058 <phase_4+76>
   0x0000000000401051 <+69>:	cmpl   $0x0,0xc(%rsp)
   0x0000000000401056 <+74>:	je     0x40105d <phase_4+81>
   0x0000000000401058 <+76>:	call   0x40143a <explode_bomb>
   0x000000000040105d <+81>:	add    $0x18,%rsp
   0x0000000000401061 <+85>:	ret
End of assembler dump.
```

```
Dump of assembler code for function func4:
   0x0000000000400fce <+0>:	sub    $0x8,%rsp
   0x0000000000400fd2 <+4>:	mov    %edx,%eax
   0x0000000000400fd4 <+6>:	sub    %esi,%eax
   0x0000000000400fd6 <+8>:	mov    %eax,%ecx
   0x0000000000400fd8 <+10>:	shr    $0x1f,%ecx
   0x0000000000400fdb <+13>:	add    %ecx,%eax
   0x0000000000400fdd <+15>:	sar    $1,%eax
   0x0000000000400fdf <+17>:	lea    (%rax,%rsi,1),%ecx
   0x0000000000400fe2 <+20>:	cmp    %edi,%ecx
   0x0000000000400fe4 <+22>:	jle    0x400ff2 <func4+36>
   0x0000000000400fe6 <+24>:	lea    -0x1(%rcx),%edx
   0x0000000000400fe9 <+27>:	call   0x400fce <func4>
   0x0000000000400fee <+32>:	add    %eax,%eax
   0x0000000000400ff0 <+34>:	jmp    0x401007 <func4+57>
   0x0000000000400ff2 <+36>:	mov    $0x0,%eax
   0x0000000000400ff7 <+41>:	cmp    %edi,%ecx
   0x0000000000400ff9 <+43>:	jge    0x401007 <func4+57>
   0x0000000000400ffb <+45>:	lea    0x1(%rcx),%esi
   0x0000000000400ffe <+48>:	call   0x400fce <func4>
   0x0000000000401003 <+53>:	lea    0x1(%rax,%rax,1),%eax
   0x0000000000401007 <+57>:	add    $0x8,%rsp
   0x000000000040100b <+61>:	ret
End of assembler dump.
```

ใน `phase_4`:

- `sscanf(input, "%d %d", &x, &y)` ต้องได้ **2 ค่าพอดี** (`cmp $0x2,%eax; jne`)
- `cmpl $0xe,0x8(%rsp); jbe` บังคับ `0 <= x <= 14` (unsigned)
- เรียก `func4(x, 0, 14)` แล้วต้องได้ค่าคืนเป็น 0 (`test %eax,%eax; jne explode`)
- `cmpl $0x0,0xc(%rsp)` บังคับ `y == 0`

`func4(x, lo, hi)` คือ **binary search แบบ recursive** เขียนเป็นภาษา C ได้ว่า

```c
int func4(int x, int lo, int hi) {
    int mid = lo + (hi - lo) / 2;      // shr/add/sar คือการหารด้วย 2 ที่ปัดเข้าหา 0
    if (mid > x)  return 2 * func4(x, lo, mid - 1);       // ไปทางซ้าย: คูณ 2
    if (mid < x)  return 2 * func4(x, mid + 1, hi) + 1;   // ไปทางขวา: คูณ 2 บวก 1
    return 0;                                              // เจอแล้ว
}
```

ค่าที่คืนเปรียบเหมือนบันทึกเส้นทาง: ไปทางซ้ายได้บิต 0 ไปทางขวาได้บิต 1 ผลจะเป็น 0 ได้ก็ต่อเมื่อ **ไม่เคยไปทางขวาเลย** เส้นทางที่ไปทางซ้ายอย่างเดียวจาก `[0,14]` มี mid เป็น 7 → 3 → 1 → 0 ดังนั้น `x` ที่ใช้ได้คือ 7, 3, 1, 0 เลือก `x = 7` เพราะเจอตั้งแต่ครั้งแรกโดยไม่ต้องเรียกซ้ำ

**เงื่อนไข:** `x ∈ {0, 1, 3, 7}` และ `y = 0`

### คำสั่ง GDB ที่ใช้และผลลัพธ์

```
(gdb) break explode_bomb
(gdb) break *0x40103a            # ก่อนเรียก func4
(gdb) break *0x40104d            # หลัง func4 คืนค่า
(gdb) run solution.txt
Breakpoint 3, 0x000000000040103a in phase_4 ()
(gdb) x/s 0x4025cf
0x4025cf:	"%d %d"
(gdb) p $eax
$1 = 2
(gdb) x/2dw $rsp+8
0x7fffffffaaf8:	7	0
(gdb) continue
Breakpoint 4, 0x000000000040104d in phase_4 ()
(gdb) p $eax
$2 = 0
(gdb) x/dw $rsp+0xc
0x7fffffffaafc:	0
```

- `p $eax = 2` ยืนยันว่า `sscanf` อ่านได้ 2 ค่า (`x = 7`, `y = 0`)
- หลัง `func4` คืนค่า `%eax = 0` จึงผ่านการตรวจแรก และ `y = 0` ผ่านการตรวจที่สอง

### คำตอบและผลการทดสอบ

```
7 0
```

โปรแกรมพิมพ์ `So you got that one.  Try this one.` และทดลองเพิ่ม: `3 0` ผ่าน ส่วน `2 0` ระเบิด เพราะเส้นทางของ 2 มีการไปทางขวา

> ใน `solution.txt` บรรทัดนี้เขียนเป็น `7 0 DrEvil` เพื่อเปิดด่านลับ (ดูหัวข้อ Secret Phase) รูปแบบ `"%d %d"` อ่านแค่สองตัวเลขแรก จึงยังผ่าน Phase 4 ตามปกติ

---

## Phase 5

### แนวคิดและการวิเคราะห์ Assembly

```
Dump of assembler code for function phase_5:
   0x0000000000401062 <+0>:	push   %rbx
   0x0000000000401063 <+1>:	sub    $0x20,%rsp
   0x0000000000401067 <+5>:	mov    %rdi,%rbx
   0x000000000040106a <+8>:	mov    %fs:0x28,%rax
   0x0000000000401073 <+17>:	mov    %rax,0x18(%rsp)
   0x0000000000401078 <+22>:	xor    %eax,%eax
   0x000000000040107a <+24>:	call   0x40131b <string_length>
   0x000000000040107f <+29>:	cmp    $0x6,%eax
   0x0000000000401082 <+32>:	je     0x4010d2 <phase_5+112>
   0x0000000000401084 <+34>:	call   0x40143a <explode_bomb>
   0x0000000000401089 <+39>:	jmp    0x4010d2 <phase_5+112>
   0x000000000040108b <+41>:	movzbl (%rbx,%rax,1),%ecx
   0x000000000040108f <+45>:	mov    %cl,(%rsp)
   0x0000000000401092 <+48>:	mov    (%rsp),%rdx
   0x0000000000401096 <+52>:	and    $0xf,%edx
   0x0000000000401099 <+55>:	movzbl 0x4024b0(%rdx),%edx
   0x00000000004010a0 <+62>:	mov    %dl,0x10(%rsp,%rax,1)
   0x00000000004010a4 <+66>:	add    $0x1,%rax
   0x00000000004010a8 <+70>:	cmp    $0x6,%rax
   0x00000000004010ac <+74>:	jne    0x40108b <phase_5+41>
   0x00000000004010ae <+76>:	movb   $0x0,0x16(%rsp)
   0x00000000004010b3 <+81>:	mov    $0x40245e,%esi
   0x00000000004010b8 <+86>:	lea    0x10(%rsp),%rdi
   0x00000000004010bd <+91>:	call   0x401338 <strings_not_equal>
   0x00000000004010c2 <+96>:	test   %eax,%eax
   0x00000000004010c4 <+98>:	je     0x4010d9 <phase_5+119>
   0x00000000004010c6 <+100>:	call   0x40143a <explode_bomb>
   0x00000000004010cb <+105>:	nopl   0x0(%rax,%rax,1)
   0x00000000004010d0 <+110>:	jmp    0x4010d9 <phase_5+119>
   0x00000000004010d2 <+112>:	mov    $0x0,%eax
   0x00000000004010d7 <+117>:	jmp    0x40108b <phase_5+41>
   0x00000000004010d9 <+119>:	mov    0x18(%rsp),%rax
   0x00000000004010de <+124>:	xor    %fs:0x28,%rax
   0x00000000004010e7 <+133>:	je     0x4010ee <phase_5+140>
   0x00000000004010e9 <+135>:	call   0x400b30 <__stack_chk_fail@plt>
   0x00000000004010ee <+140>:	add    $0x20,%rsp
   0x00000000004010f2 <+144>:	pop    %rbx
   0x00000000004010f3 <+145>:	ret
End of assembler dump.
```

- `string_length(input) == 6` ต้องป้อนสตริงยาว 6 ตัวอักษร
- ลูป 6 รอบ (`%rax` = i): `movzbl (%rbx,%rax,1),%ecx` อ่านตัวอักษรที่ i, `and $0xf,%edx` เก็บแค่ 4 บิตล่าง แล้ว `movzbl 0x4024b0(%rdx),%edx` ใช้เป็น index ไปเปิดตาราง `array` ที่ `0x4024b0` ผลเก็บไว้ที่ `0x10(%rsp)+i`
- ปิดท้ายสตริงด้วย `\0` แล้วเทียบกับสตริงที่ `0x40245e` ด้วย `strings_not_equal`

เขียนเป็นภาษา C ได้ว่า

```c
char out[7];
for (int i = 0; i < 6; i++)
    out[i] = array[input[i] & 0xF];   // array = "maduiersnfotvbyl"
out[6] = '\0';
if (strings_not_equal(out, "flyers")) explode_bomb();
```

ตาราง `array` (16 ตัวแรก) และ index ที่ต้องการ

| index | 0 | 1 | 2 | 3 | 4 | 5 | 6 | 7 | 8 | 9 | 10 | 11 | 12 | 13 | 14 | 15 |
|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|---|
| ตัวอักษร | m | a | d | u | i | **e** | **r** | **s** | n | **f** | o | t | v | b | **y** | **l** |

คำว่า `flyers` ต้องใช้ index 9, 15, 14, 5, 6, 7 จึงต้องหาตัวอักษรที่ 4 บิตล่างเท่ากับค่าเหล่านี้ ใช้ตัวพิมพ์เล็กช่วง `0x60` ถึง `0x6f`

| ตัวที่ | ต้องการ | index | ASCII ที่ใช้ | ตัวอักษรที่ป้อน |
|---|---|---|---|---|
| 1 | f | 9 = `0x9` | `0x69` | `i` |
| 2 | l | 15 = `0xf` | `0x6f` | `o` |
| 3 | y | 14 = `0xe` | `0x6e` | `n` |
| 4 | e | 5 = `0x5` | `0x65` | `e` |
| 5 | r | 6 = `0x6` | `0x66` | `f` |
| 6 | s | 7 = `0x7` | `0x67` | `g` |

**เงื่อนไข:** สตริงยาว 6 ตัว และ 4 บิตล่างของแต่ละตัวต้องเป็น 9, 15, 14, 5, 6, 7 ตามลำดับ

### คำสั่ง GDB ที่ใช้และผลลัพธ์

```
(gdb) break explode_bomb
(gdb) break phase_5
(gdb) break *0x4010bd            # ก่อนเรียก strings_not_equal
(gdb) run solution.txt
Breakpoint 2, 0x0000000000401062 in phase_5 ()
(gdb) x/s $rdi
0x6038c0 <input_strings+320>:	"ionefg"
(gdb) x/s 0x4024b0
0x4024b0 <array.3449>:	"maduiersnfotvbylSo you think you can stop the bomb with ctrl-c, do you?"
(gdb) x/16cb 0x4024b0
0x4024b0 <array.3449>:	109 'm'	97 'a'	100 'd'	117 'u'	105 'i'	101 'e'	114 'r'	115 's'
0x4024b8 <array.3449+8>:	110 'n'	102 'f'	111 'o'	116 't'	118 'v'	98 'b'	121 'y'	108 'l'
(gdb) x/s 0x40245e
0x40245e:	"flyers"
(gdb) continue
Breakpoint 3, 0x00000000004010bd in phase_5 ()
(gdb) x/6xb $rbx
0x6038c0 <input_strings+320>:	0x69	0x6f	0x6e	0x65	0x66	0x67
(gdb) x/s $rdi
0x7fffffffaaf0:	"flyers"
(gdb) x/s $rsi
0x40245e:	"flyers"
```

- `x/s 0x4024b0` ได้สตริงยาวต่อกัน แต่โค้ดใช้แค่ 16 ตัวแรก (index 0 ถึง 15 เพราะ `& 0xf`) จึงใช้ `x/16cb` ดูทีละตัว
- `x/6xb $rbx` แสดงค่า ASCII ของอินพุต 4 บิตล่างคือ 9, f, e, 5, 6, 7 ตรงกับ index ที่ต้องการ
- ก่อนเทียบ `%rdi` (สตริงที่แปลงแล้ว) และ `%rsi` (สตริงเป้าหมาย) เป็น `"flyers"` ทั้งคู่

### คำตอบและผลการทดสอบ

```
ionefg
```

โปรแกรมพิมพ์ `Good work!  On to the next...` คำตอบไม่ได้มีแบบเดียว เช่น `IONEFG` (`0x49 0x4f 0x4e 0x45 0x46 0x47`) มี 4 บิตล่างเหมือนกันจึงผ่านเช่นกัน ซึ่งได้ทดสอบแล้ว

---

## Phase 6

### แนวคิดและการวิเคราะห์ Assembly

<details>
<summary>Assembly ของ phase_6 ทั้งฟังก์ชัน (คลิกเพื่อดู)</summary>

```
Dump of assembler code for function phase_6:
   0x00000000004010f4 <+0>:	push   %r14
   0x00000000004010f6 <+2>:	push   %r13
   0x00000000004010f8 <+4>:	push   %r12
   0x00000000004010fa <+6>:	push   %rbp
   0x00000000004010fb <+7>:	push   %rbx
   0x00000000004010fc <+8>:	sub    $0x50,%rsp
   0x0000000000401100 <+12>:	mov    %rsp,%r13
   0x0000000000401103 <+15>:	mov    %rsp,%rsi
   0x0000000000401106 <+18>:	call   0x40145c <read_six_numbers>
   0x000000000040110b <+23>:	mov    %rsp,%r14
   0x000000000040110e <+26>:	mov    $0x0,%r12d
   0x0000000000401114 <+32>:	mov    %r13,%rbp
   0x0000000000401117 <+35>:	mov    0x0(%r13),%eax
   0x000000000040111b <+39>:	sub    $0x1,%eax
   0x000000000040111e <+42>:	cmp    $0x5,%eax
   0x0000000000401121 <+45>:	jbe    0x401128 <phase_6+52>
   0x0000000000401123 <+47>:	call   0x40143a <explode_bomb>
   0x0000000000401128 <+52>:	add    $0x1,%r12d
   0x000000000040112c <+56>:	cmp    $0x6,%r12d
   0x0000000000401130 <+60>:	je     0x401153 <phase_6+95>
   0x0000000000401132 <+62>:	mov    %r12d,%ebx
   0x0000000000401135 <+65>:	movslq %ebx,%rax
   0x0000000000401138 <+68>:	mov    (%rsp,%rax,4),%eax
   0x000000000040113b <+71>:	cmp    %eax,0x0(%rbp)
   0x000000000040113e <+74>:	jne    0x401145 <phase_6+81>
   0x0000000000401140 <+76>:	call   0x40143a <explode_bomb>
   0x0000000000401145 <+81>:	add    $0x1,%ebx
   0x0000000000401148 <+84>:	cmp    $0x5,%ebx
   0x000000000040114b <+87>:	jle    0x401135 <phase_6+65>
   0x000000000040114d <+89>:	add    $0x4,%r13
   0x0000000000401151 <+93>:	jmp    0x401114 <phase_6+32>
   0x0000000000401153 <+95>:	lea    0x18(%rsp),%rsi
   0x0000000000401158 <+100>:	mov    %r14,%rax
   0x000000000040115b <+103>:	mov    $0x7,%ecx
   0x0000000000401160 <+108>:	mov    %ecx,%edx
   0x0000000000401162 <+110>:	sub    (%rax),%edx
   0x0000000000401164 <+112>:	mov    %edx,(%rax)
   0x0000000000401166 <+114>:	add    $0x4,%rax
   0x000000000040116a <+118>:	cmp    %rsi,%rax
   0x000000000040116d <+121>:	jne    0x401160 <phase_6+108>
   0x000000000040116f <+123>:	mov    $0x0,%esi
   0x0000000000401174 <+128>:	jmp    0x401197 <phase_6+163>
   0x0000000000401176 <+130>:	mov    0x8(%rdx),%rdx
   0x000000000040117a <+134>:	add    $0x1,%eax
   0x000000000040117d <+137>:	cmp    %ecx,%eax
   0x000000000040117f <+139>:	jne    0x401176 <phase_6+130>
   0x0000000000401181 <+141>:	jmp    0x401188 <phase_6+148>
   0x0000000000401183 <+143>:	mov    $0x6032d0,%edx
   0x0000000000401188 <+148>:	mov    %rdx,0x20(%rsp,%rsi,2)
   0x000000000040118d <+153>:	add    $0x4,%rsi
   0x0000000000401191 <+157>:	cmp    $0x18,%rsi
   0x0000000000401195 <+161>:	je     0x4011ab <phase_6+183>
   0x0000000000401197 <+163>:	mov    (%rsp,%rsi,1),%ecx
   0x000000000040119a <+166>:	cmp    $0x1,%ecx
   0x000000000040119d <+169>:	jle    0x401183 <phase_6+143>
   0x000000000040119f <+171>:	mov    $0x1,%eax
   0x00000000004011a4 <+176>:	mov    $0x6032d0,%edx
   0x00000000004011a9 <+181>:	jmp    0x401176 <phase_6+130>
   0x00000000004011ab <+183>:	mov    0x20(%rsp),%rbx
   0x00000000004011b0 <+188>:	lea    0x28(%rsp),%rax
   0x00000000004011b5 <+193>:	lea    0x50(%rsp),%rsi
   0x00000000004011ba <+198>:	mov    %rbx,%rcx
   0x00000000004011bd <+201>:	mov    (%rax),%rdx
   0x00000000004011c0 <+204>:	mov    %rdx,0x8(%rcx)
   0x00000000004011c4 <+208>:	add    $0x8,%rax
   0x00000000004011c8 <+212>:	cmp    %rsi,%rax
   0x00000000004011cb <+215>:	je     0x4011d2 <phase_6+222>
   0x00000000004011cd <+217>:	mov    %rdx,%rcx
   0x00000000004011d0 <+220>:	jmp    0x4011bd <phase_6+201>
   0x00000000004011d2 <+222>:	movq   $0x0,0x8(%rdx)
   0x00000000004011da <+230>:	mov    $0x5,%ebp
   0x00000000004011df <+235>:	mov    0x8(%rbx),%rax
   0x00000000004011e3 <+239>:	mov    (%rax),%eax
   0x00000000004011e5 <+241>:	cmp    %eax,(%rbx)
   0x00000000004011e7 <+243>:	jge    0x4011ee <phase_6+250>
   0x00000000004011e9 <+245>:	call   0x40143a <explode_bomb>
   0x00000000004011ee <+250>:	mov    0x8(%rbx),%rbx
   0x00000000004011f2 <+254>:	sub    $0x1,%ebp
   0x00000000004011f5 <+257>:	jne    0x4011df <phase_6+235>
   0x00000000004011f7 <+259>:	add    $0x50,%rsp
   0x00000000004011fb <+263>:	pop    %rbx
   0x00000000004011fc <+264>:	pop    %rbp
   0x00000000004011fd <+265>:	pop    %r12
   0x00000000004011ff <+267>:	pop    %r13
   0x0000000000401201 <+269>:	pop    %r14
   0x0000000000401203 <+271>:	ret
End of assembler dump.
```

</details>

ฟังก์ชันนี้ยาว จึงแบ่งอ่านเป็น 5 ส่วนตามจุดที่มีการกระโดดกลับ

1. **อ่านตัวเลข 6 ตัว** ด้วย `read_six_numbers` ลงใน `a[0..5]` ที่ `(%rsp)`
2. **`0x40110b` ถึง `0x401151` ตรวจค่า:** `sub $0x1,%eax; cmp $0x5,%eax; jbe` บังคับให้ `1 <= a[i] <= 6` และลูปซ้อนด้านในเทียบ `a[i]` กับทุกตัวที่ตามมา (`cmp %eax,0x0(%rbp); jne`) จึงต้อง **ไม่ซ้ำกัน** สรุปคือ อินพุตต้องเป็นการเรียงสับเปลี่ยน (permutation) ของ 1 ถึง 6
3. **`0x401153` ถึง `0x40116d` แปลงค่า:** `mov $0x7,%ecx; sub (%rax),%edx; mov %edx,(%rax)` คือ `a[i] = 7 - a[i]`
4. **`0x40116f` ถึง `0x4011a9` เลือก node:** เริ่มที่ `0x6032d0` (`node1`) แล้วเดินตาม pointer `next` ที่ offset 8 (`mov 0x8(%rdx),%rdx`) ไป `a[i]-1` ครั้ง เก็บแอดเดรสของ node ที่ `a[i]` ลงใน array `p[i]` ที่ `0x20(%rsp)` ดังนั้น `p[i] = &node[a[i]]`
5. **`0x4011ab` ถึง `0x4011d2` ต่อ linked list ใหม่** ตามลำดับใน `p` (`p[i]->next = p[i+1]`, ตัวสุดท้ายชี้ NULL) แล้ว **`0x4011da` ถึง `0x4011f5` ตรวจ** `mov 0x8(%rbx),%rax; mov (%rax),%eax; cmp %eax,(%rbx); jge` ว่าค่าของแต่ละ node ต้อง **มากกว่าหรือเท่ากับ** ค่าของ node ถัดไป คือ list ต้องเรียงจากมากไปน้อย

โครงสร้างของ node (ขนาด 16 Bytes) อนุมานจาก offset ที่โค้ดใช้

```c
struct node {
    int value;          // offset 0  (ค่าที่ใช้เปรียบเทียบ)
    int id;             // offset 4  (หมายเลข node 1-6)
    struct node *next;  // offset 8
};
```

ค่าของแต่ละ node (อ่านจาก GDB ด้านล่าง) และการเรียงจากมากไปน้อย

| node | value (hex) | value | ลำดับเมื่อเรียงมากไปน้อย |
|---|---|---|---|
| 1 | `0x14c` | 332 | 5 |
| 2 | `0x0a8` | 168 | 6 |
| 3 | `0x39c` | 924 | 1 |
| 4 | `0x2b3` | 691 | 2 |
| 5 | `0x1dd` | 477 | 3 |
| 6 | `0x1bb` | 443 | 4 |

ลำดับ node ที่ต้องการหลังแปลงค่าคือ `3 4 5 6 1 2` เนื่องจากโปรแกรมทำ `a[i] = 7 - a[i]` ก่อน อินพุตจึงต้องเป็น `7 - 3, 7 - 4, 7 - 5, 7 - 6, 7 - 1, 7 - 2` = `4 3 2 1 6 5`

**เงื่อนไข:** อินพุตเป็น permutation ของ 1 ถึง 6 และเมื่อแปลงเป็น `7 - a[i]` แล้ว node ที่เลือกต้องเรียงค่าจากมากไปน้อย

### คำสั่ง GDB ที่ใช้และผลลัพธ์

```
(gdb) break explode_bomb
(gdb) break *0x401153            # หลังตรวจช่วงและตรวจค่าซ้ำ
(gdb) break *0x4011ab            # หลังแปลง 7 - a[i] และเลือก node
(gdb) break *0x4011da            # หลังต่อ list ใหม่ ก่อนตรวจการเรียง
(gdb) run solution.txt
Breakpoint 3, 0x0000000000401153 in phase_6 ()
(gdb) x/6dw $rsp
0x7fffffffaa90:	4	3	2	1
0x7fffffffaaa0:	6	5
(gdb) continue
Breakpoint 4, 0x00000000004011ab in phase_6 ()
(gdb) x/6dw $rsp
0x7fffffffaa90:	3	4	5	6
0x7fffffffaaa0:	1	2
(gdb) x/12gx 0x6032d0
0x6032d0 <node1>:	0x000000010000014c	0x00000000006032e0
0x6032e0 <node2>:	0x00000002000000a8	0x00000000006032f0
0x6032f0 <node3>:	0x000000030000039c	0x0000000000603300
0x603300 <node4>:	0x00000004000002b3	0x0000000000603310
0x603310 <node5>:	0x00000005000001dd	0x0000000000603320
0x603320 <node6>:	0x00000006000001bb	0x0000000000000000
(gdb) p *(int*)0x6032d0@2
$1 = {332, 1}
(gdb) p *(int*)0x6032e0@2
$2 = {168, 2}
(gdb) p *(int*)0x6032f0@2
$3 = {924, 3}
(gdb) p *(int*)0x603300@2
$4 = {691, 4}
(gdb) p *(int*)0x603310@2
$5 = {477, 5}
(gdb) p *(int*)0x603320@2
$6 = {443, 6}
(gdb) x/6gx $rsp+0x20
0x7fffffffaab0:	0x00000000006032f0	0x0000000000603300
0x7fffffffaac0:	0x0000000000603310	0x0000000000603320
0x7fffffffaad0:	0x00000000006032d0	0x00000000006032e0
(gdb) continue
Breakpoint 5, 0x00000000004011da in phase_6 ()
(gdb) p *(int*)$rbx
$7 = 924
(gdb) p *(int*)(*(long*)($rbx+8))
$8 = 691
   ... เดินต่อไปตาม next ได้ 477, 443, 332, 168
```

- `x/12gx 0x6032d0` แสดง 6 node ติดกัน ในแต่ละแถว 8 Bytes แรกคือ `id` (4 Bytes บน) กับ `value` (4 Bytes ล่าง เพราะเป็น Little-endian) และ 8 Bytes ถัดไปคือ `next` ซึ่งยืนยัน struct ข้างต้น
- `p *(int*)ADDR@2` แยก `value` กับ `id` ของแต่ละ node ให้อ่านง่าย
- ที่ `0x4011ab` array ถูกแปลงเป็น `3 4 5 6 1 2` และ `x/6gx $rsp+0x20` แสดง pointer ที่เลือกได้ คือ node3, node4, node5, node6, node1, node2
- ที่ `0x4011da` เดินตาม list ใหม่ได้ค่า 924, 691, 477, 443, 332, 168 ซึ่งลดลงทุกตัว การตรวจ `jge` จึงผ่านทั้ง 5 ครั้ง

### คำตอบและผลการทดสอบ

```
4 3 2 1 6 5
```

โปรแกรมพิมพ์ `Congratulations! You've defused the bomb!` ส่วนการทดลองป้อน `1 2 3 4 5 6` ระเบิด เพราะได้ลำดับ node 6, 5, 4, 3, 2, 1 ซึ่งมี 443 < 477 จึงไม่เรียงจากมากไปน้อย

---

## Secret Phase (ด่านลับ)

คอมเมนต์ท้าย `bomb.c` ใบ้ว่า *"isn't something... missing?"* และ `nm bomb` มีฟังก์ชัน `secret_phase` ที่ `main` ไม่ได้เรียกตรง ๆ

### วิธีเปิดด่านลับ

<details>
<summary>Assembly ของ phase_defused (คลิกเพื่อดู)</summary>

```
Dump of assembler code for function phase_defused:
   0x00000000004015c4 <+0>:	sub    $0x78,%rsp
   0x00000000004015c8 <+4>:	mov    %fs:0x28,%rax
   0x00000000004015d1 <+13>:	mov    %rax,0x68(%rsp)
   0x00000000004015d6 <+18>:	xor    %eax,%eax
   0x00000000004015d8 <+20>:	cmpl   $0x6,0x202181(%rip)        # 0x603760 <num_input_strings>
   0x00000000004015df <+27>:	jne    0x40163f <phase_defused+123>
   0x00000000004015e1 <+29>:	lea    0x10(%rsp),%r8
   0x00000000004015e6 <+34>:	lea    0xc(%rsp),%rcx
   0x00000000004015eb <+39>:	lea    0x8(%rsp),%rdx
   0x00000000004015f0 <+44>:	mov    $0x402619,%esi
   0x00000000004015f5 <+49>:	mov    $0x603870,%edi
   0x00000000004015fa <+54>:	call   0x400bf0 <__isoc99_sscanf@plt>
   0x00000000004015ff <+59>:	cmp    $0x3,%eax
   0x0000000000401602 <+62>:	jne    0x401635 <phase_defused+113>
   0x0000000000401604 <+64>:	mov    $0x402622,%esi
   0x0000000000401609 <+69>:	lea    0x10(%rsp),%rdi
   0x000000000040160e <+74>:	call   0x401338 <strings_not_equal>
   0x0000000000401613 <+79>:	test   %eax,%eax
   0x0000000000401615 <+81>:	jne    0x401635 <phase_defused+113>
   0x0000000000401617 <+83>:	mov    $0x4024f8,%edi
   0x000000000040161c <+88>:	call   0x400b10 <puts@plt>
   0x0000000000401621 <+93>:	mov    $0x402520,%edi
   0x0000000000401626 <+98>:	call   0x400b10 <puts@plt>
   0x000000000040162b <+103>:	mov    $0x0,%eax
   0x0000000000401630 <+108>:	call   0x401242 <secret_phase>
   0x0000000000401635 <+113>:	mov    $0x402558,%edi
   0x000000000040163a <+118>:	call   0x400b10 <puts@plt>
   0x000000000040163f <+123>:	mov    0x68(%rsp),%rax
   0x0000000000401644 <+128>:	xor    %fs:0x28,%rax
   0x000000000040164d <+137>:	je     0x401654 <phase_defused+144>
   0x000000000040164f <+139>:	call   0x400b30 <__stack_chk_fail@plt>
   0x0000000000401654 <+144>:	add    $0x78,%rsp
   0x0000000000401658 <+148>:	ret
End of assembler dump.
```

</details>

- `phase_defused` ถูกเรียกหลังทุกด่าน แต่จะทำงานพิเศษเมื่อ `num_input_strings == 6` เท่านั้น (คือหลังผ่าน Phase 6)
- จากนั้นเรียก `sscanf(0x603870, "%d %d %s", ...)` โดย `0x603870` คือบรรทัดที่ 4 ที่เราป้อน (คำตอบของ Phase 4) ถ้าอ่านได้ 3 ค่าและสตริงตัวที่ 3 เท่ากับ `"DrEvil"` (`0x402622`) จะเรียก `secret_phase`
- ดังนั้นเขียนบรรทัดของ Phase 4 เป็น `7 0 DrEvil`

### การวิเคราะห์ secret_phase และ fun7

```
Dump of assembler code for function secret_phase:
   0x0000000000401242 <+0>:	push   %rbx
   0x0000000000401243 <+1>:	call   0x40149e <read_line>
   0x0000000000401248 <+6>:	mov    $0xa,%edx
   0x000000000040124d <+11>:	mov    $0x0,%esi
   0x0000000000401252 <+16>:	mov    %rax,%rdi
   0x0000000000401255 <+19>:	call   0x400bd0 <strtol@plt>
   0x000000000040125a <+24>:	mov    %rax,%rbx
   0x000000000040125d <+27>:	lea    -0x1(%rax),%eax
   0x0000000000401260 <+30>:	cmp    $0x3e8,%eax
   0x0000000000401265 <+35>:	jbe    0x40126c <secret_phase+42>
   0x0000000000401267 <+37>:	call   0x40143a <explode_bomb>
   0x000000000040126c <+42>:	mov    %ebx,%esi
   0x000000000040126e <+44>:	mov    $0x6030f0,%edi
   0x0000000000401273 <+49>:	call   0x401204 <fun7>
   0x0000000000401278 <+54>:	cmp    $0x2,%eax
   0x000000000040127b <+57>:	je     0x401282 <secret_phase+64>
   0x000000000040127d <+59>:	call   0x40143a <explode_bomb>
   0x0000000000401282 <+64>:	mov    $0x402438,%edi
   0x0000000000401287 <+69>:	call   0x400b10 <puts@plt>
   0x000000000040128c <+74>:	call   0x4015c4 <phase_defused>
   0x0000000000401291 <+79>:	pop    %rbx
   0x0000000000401292 <+80>:	ret
End of assembler dump.
```

```
Dump of assembler code for function fun7:
   0x0000000000401204 <+0>:	sub    $0x8,%rsp
   0x0000000000401208 <+4>:	test   %rdi,%rdi
   0x000000000040120b <+7>:	je     0x401238 <fun7+52>
   0x000000000040120d <+9>:	mov    (%rdi),%edx
   0x000000000040120f <+11>:	cmp    %esi,%edx
   0x0000000000401211 <+13>:	jle    0x401220 <fun7+28>
   0x0000000000401213 <+15>:	mov    0x8(%rdi),%rdi
   0x0000000000401217 <+19>:	call   0x401204 <fun7>
   0x000000000040121c <+24>:	add    %eax,%eax
   0x000000000040121e <+26>:	jmp    0x40123d <fun7+57>
   0x0000000000401220 <+28>:	mov    $0x0,%eax
   0x0000000000401225 <+33>:	cmp    %esi,%edx
   0x0000000000401227 <+35>:	je     0x40123d <fun7+57>
   0x0000000000401229 <+37>:	mov    0x10(%rdi),%rdi
   0x000000000040122d <+41>:	call   0x401204 <fun7>
   0x0000000000401232 <+46>:	lea    0x1(%rax,%rax,1),%eax
   0x0000000000401236 <+50>:	jmp    0x40123d <fun7+57>
   0x0000000000401238 <+52>:	mov    $0xffffffff,%eax
   0x000000000040123d <+57>:	add    $0x8,%rsp
   0x0000000000401241 <+61>:	ret
End of assembler dump.
```

- `secret_phase` อ่านบรรทัดใหม่ แปลงด้วย `strtol` เป็น `n` แล้วตรวจ `n - 1 <= 1000` (unsigned) คือ `1 <= n <= 1001`
- เรียก `fun7(0x6030f0, n)` และผลต้องเป็น **2**
- `fun7` คือการค้นหาใน **binary search tree** ซึ่ง node มี `value` ที่ offset 0, `left` ที่ offset 8 และ `right` ที่ offset 16

```c
int fun7(struct tree *t, int n) {
    if (t == NULL)      return -1;
    if (t->value > n)   return 2 * fun7(t->left, n);       // ไปซ้าย
    if (t->value == n)  return 0;                          // เจอ
    return 2 * fun7(t->right, n) + 1;                      // ไปขวา
}
```

ต้องการผลลัพธ์ 2 ย้อนจากล่างขึ้นบน: เจอ (0) → ไปขวา (2*0+1 = 1) → ไปซ้าย (2*1 = 2) เส้นทางคือ **ซ้าย แล้ว ขวา แล้วเจอ** เมื่อดูต้นไม้จาก GDB: root = 36, ซ้ายของ root = 8, ขวาของ 8 = 22 ดังนั้น `n = 22`

(อีกคำตอบที่ได้ 2 เช่นกันคือ 20: ซ้าย → ขวา → ซ้าย → เจอ = 2*(2*(2*0)+1) = 2)

### คำสั่ง GDB ที่ใช้และผลลัพธ์

```
(gdb) break explode_bomb
(gdb) break *0x4015ff            # หลัง sscanf ใน phase_defused
(gdb) break *0x401273            # ก่อนเรียก fun7
(gdb) break *0x401278            # หลัง fun7 คืนค่า
(gdb) run solution.txt
Breakpoint 2, 0x00000000004015ff in phase_defused ()
(gdb) p $eax
$1 = 3
(gdb) x/s 0x402619
0x402619:	"%d %d %s"
(gdb) x/s 0x402622
0x402622:	"DrEvil"
(gdb) x/s 0x603870
0x603870 <input_strings+240>:	"7 0 DrEvil"
(gdb) continue
Curses, you've found the secret phase!
But finding it and solving it are quite different...
Breakpoint 3, 0x0000000000401273 in secret_phase ()
(gdb) p $esi
$2 = 22
(gdb) x/60gx 0x6030f0
0x6030f0 <n1>:	0x0000000000000024	0x0000000000603110
0x603100 <n1+16>:	0x0000000000603130	0x0000000000000000
0x603110 <n21>:	0x0000000000000008	0x0000000000603190
0x603120 <n21+16>:	0x0000000000603150	0x0000000000000000
0x603130 <n22>:	0x0000000000000032	0x0000000000603170
0x603140 <n22+16>:	0x00000000006031b0	0x0000000000000000
0x603150 <n32>:	0x0000000000000016	0x0000000000603270
0x603160 <n32+16>:	0x0000000000603230	0x0000000000000000
   ...
(gdb) continue
Breakpoint 4, 0x0000000000401278 in secret_phase ()
(gdb) p $eax
$3 = 2
```

ต้นไม้ที่อ่านได้จาก `x/60gx 0x6030f0` (แต่ละ node 32 Bytes: value, left, right)

```
                    36
             /              \
            8                50
         /     \          /      \
        6       22       45       107
       / \     /  \     /  \     /   \
      1   7   20  35   40  47   99  1001
```

- `p $eax = 3` และ `x/s` ยืนยันว่าบรรทัดที่ 4 มีคำว่า `DrEvil` ครบเงื่อนไขเปิดด่านลับ
- `p $esi = 22` คือค่า `n` ที่ส่งให้ `fun7` และหลัง `fun7` คืนค่า `%eax = 2` ตรงกับที่ต้องการ

### คำตอบและผลการทดสอบ

```
22
```

โปรแกรมพิมพ์ `Wow! You've defused the secret stage!`

---

## ผลการทดสอบรวม

```
$ ./bomb solution.txt
Welcome to my fiendish little bomb. You have 6 phases with
which to blow yourself up. Have a nice day!
Phase 1 defused. How about the next one?
That's number 2.  Keep going!
Halfway there!
So you got that one.  Try this one.
Good work!  On to the next...
Curses, you've found the secret phase!
But finding it and solving it are quite different...
Wow! You've defused the secret stage!
Congratulations! You've defused the bomb!
```

ผ่านครบทั้ง 6 ด่านและด่านลับ โปรแกรมจบด้วย exit code 0

## สิ่งที่ได้เรียนรู้

- โครงสร้างภาษา C แต่ละแบบมีรูปแบบ Assembly ที่จำได้: ลูป (Phase 2), switch แบบ jump table (Phase 3), recursion (Phase 4), การใช้ค่าเป็น index ของ array (Phase 5), linked list (Phase 6) และ binary search tree (Secret Phase)
- การเปรียบเทียบแบบ unsigned (`ja`, `jbe`) ใช้ตรวจช่วงทั้งสองด้านในคำสั่งเดียว เพราะค่าติดลบจะกลายเป็นเลขบวกที่มาก
- ข้อมูลลับที่เก็บไว้ในไฟล์ executable (สตริง, ตาราง, โครงสร้างข้อมูล) อ่านได้ด้วย `strings`, `objdump` และ GDB เสมอ ในมุมความปลอดภัย จึงไม่ควรฝังรหัสผ่านหรือ logic การตรวจสิทธิ์ไว้ในโปรแกรมฝั่งผู้ใช้โดยคิดว่าจะไม่มีใครอ่านได้
