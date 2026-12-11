veyra-mmu-boot 1
platform a53-qemu-9.2-mmu-nc
import module slots 8 bytes 64 owner_ceiling 128 ceiling 176
arena mask 165
arguments index 2 offset 1 delta 2
stack_extent 15872
probe none
fn boot
enable_mmu
call module
report
end
