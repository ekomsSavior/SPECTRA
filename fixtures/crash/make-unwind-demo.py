"""Create a teaching context consistent with training.exe's compiler unwind records.
No binary is run. This is explicitly constructed evidence, not a Windows capture.
"""
from pathlib import Path
import struct
root=Path(__file__).resolve().parent
b=bytearray((root/'training.dmp').read_bytes())
u32=lambda at:struct.unpack_from('<I',b,at)[0]
streams={u32(32+i*12):u32(40+i*12) for i in range(u32(8))}
th=streams[3]+4
stack=u32(th+36); context=u32(th+44)
b[stack:stack+256]=bytes(256)
for off,value in [(0x28,0x140003000),(0x30,0x7ff00060),(0x38,0x140001036),(0x60,0),(0x68,0)]:struct.pack_into('<Q',b,stack+off,value)
for off,value in [(152,0x7ff00028),(160,0x7ff00028),(248,0x140001009)]:struct.pack_into('<Q',b,context+off,value)
struct.pack_into('<Q',b,streams[6]+24,0x140001009)
(root/'unwind-training.dmp').write_bytes(b)
