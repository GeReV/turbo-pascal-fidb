; HANG.ASM - infinite loop, used to test that dosrun kills a hung DOS program.
; Build: nasm -f bin -o HANG.COM HANG.ASM
        org 100h
        jmp $
