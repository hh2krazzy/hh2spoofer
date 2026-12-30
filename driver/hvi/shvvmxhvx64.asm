    .code
    extern ShvVmxEntryHandler:proc
    extern ShvOsCaptureContext:proc
    ShvVmxEntry PROC
    push    rcx
    lea     rcx, [rsp+8h]
    call    ShvOsCaptureContext
    jmp     ShvVmxEntryHandler
    ShvVmxEntry ENDP
    ShvInvEpt PROC
        mov     eax, ecx
        db      66h, 0Fh, 38h, 80h, 02h
        ret
    ShvInvEpt ENDP
    end
