from pathlib import Path
import struct,json,hashlib
import sys
out=Path(__file__).resolve().parent;pe=Path(sys.argv[1]).read_bytes()
u16=lambda b,o:struct.unpack_from('<H',b,o)[0];u32=lambda b,o:struct.unpack_from('<I',b,o)[0]
nt=u32(pe,60);opt=nt+24;size=u32(pe,opt+56);base=struct.unpack_from('<Q',pe,opt+24)[0];sections=[];image=bytearray(size);image[:u32(pe,opt+60)]=pe[:u32(pe,opt+60)]
for i in range(u16(pe,nt+6)):
 o=opt+u16(pe,nt+20)+i*40;va=u32(pe,o+12);n=u32(pe,o+16);raw=u32(pe,o+20);image[va:va+n]=pe[raw:raw+n];sections.append((va,n,raw))
debug=u32(pe,opt+112+6*8);cvsize=u32(image,debug+16);cvrva=u32(image,debug+20);cv=image[cvrva:cvrva+cvsize];assert cv[:4]==b'RSDS'
# Remove absolute build paths while retaining the compiled image's true GUID and age.
cv=cv[:24]+b'crash-training.pdb\0'
b=bytearray(32+6*12);directory=[]
def add(data):
 while len(b)%8:b.append(0)
 at=len(b);b.extend(data);return at
def stream(kind,data):
 at=add(data);directory.append((kind,len(data),at));return at
name='SPECTRA benign synthetic snapshot/training.exe'.encode('utf-16le');nameptr=add(struct.pack('<I',len(name))+name);cvptr=add(cv)
stackbase=0x7ff00000;stack=bytearray(256);struct.pack_into('<QQ',stack,0x40,stackbase+0x80,base+0x1025);struct.pack_into('<QQ',stack,0x80,0,base+0x1030);sptr=add(stack);iptr=add(image)
ctx=bytearray(1232);struct.pack_into('<I',ctx,48,0x100003);struct.pack_into('<Q',ctx,128,base+0x3000);struct.pack_into('<Q',ctx,152,stackbase+0x20);struct.pack_into('<Q',ctx,160,stackbase+0x40);struct.pack_into('<Q',ctx,248,base+0x1008);cptr=add(ctx)
sys=bytearray(56);struct.pack_into('<H',sys,0,9);sys[6]=1;struct.pack_into('<IIII',sys,8,10,0,19045,2);stream(7,sys)
mod=bytearray(108);struct.pack_into('<QIIII',mod,0,base,size,0,u32(pe,nt+8),nameptr);struct.pack_into('<II',mod,76,len(cv),cvptr);stream(4,struct.pack('<I',1)+mod)
thr=bytearray(48);struct.pack_into('<I',thr,0,42);struct.pack_into('<QII',thr,24,stackbase,len(stack),sptr);struct.pack_into('<II',thr,40,len(ctx),cptr);stream(3,struct.pack('<I',1)+thr)
stream(5,struct.pack('<I',2)+struct.pack('<QII',base,len(image),iptr)+struct.pack('<QII',stackbase,len(stack),sptr))
ex=bytearray(168);struct.pack_into('<I',ex,0,42);struct.pack_into('<I',ex,8,0xc0000005);struct.pack_into('<Q',ex,24,base+0x1008);struct.pack_into('<I',ex,32,2);struct.pack_into('<QQ',ex,40,0,0x20);struct.pack_into('<II',ex,160,len(ctx),cptr);stream(6,ex)
stream(10,b'SYNTHETIC teaching snapshot, not a Windows crash capture. Compiled benign PE/PDB; invented registers, stack and exception.\0')
struct.pack_into('<IIIIIIQ',b,0,0x504d444d,0xa793,len(directory),32,0,1796774400,0)
for i,item in enumerate(directory):struct.pack_into('<III',b,32+i*12,*item)
(out/'training.dmp').write_bytes(b)
(out/'expected.json').write_text(json.dumps({'architecture':'x64','thread':42,'moduleBase':hex(base),'packet':hex(base+0x3000),'packetFields':{'length':4,'status':7,'payload':hex(base+0x2000)},'guidBytes':cv[4:20].hex(),'age':u32(cv,20),'dumpSha256':hashlib.sha256(b).hexdigest(),'pdbSha256':hashlib.sha256((out/'training.pdb').read_bytes()).hexdigest()},indent=2)+'\n')
print('Synthetic minidump',len(b),'bytes; actual LLVM-generated native PDB', (out/'training.pdb').stat().st_size)
