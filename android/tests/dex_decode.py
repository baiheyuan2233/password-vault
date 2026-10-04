"""Project-owned binary manifest/DEX reader for release verification."""
import struct, pathlib, json
def u16(b,o): return struct.unpack_from('<H',b,o)[0]
def u32(b,o): return struct.unpack_from('<I',b,o)[0]
def uleb(b,o):
    v=0; shift=0
    while True:
        n=b[o]; o+=1; v|=(n&127)<<shift
        if n<128: return v,o
        shift+=7
def pool(b,o):
    count=u32(b,o+8); flags=u32(b,o+16); start=o+u32(b,o+20)
    strings=[]
    for n in range(count):
        p=start+u32(b,o+28+n*4)
        if flags&256:
            if b[p]&128:p+=2
            else:p+=1
            size=b[p];p+=1
            if size&128:size=((size&127)<<8)|b[p];p+=1
            strings.append(b[p:p+size].decode('utf-8','replace'))
        else:
            size=u16(b,p);p+=2
            if size&32768:size=((size&32767)<<16)|u16(b,p);p+=2
            strings.append(b[p:p+size*2].decode('utf-16le','replace'))
    return strings
def axml(path):
    b=path if isinstance(path,(bytes,bytearray)) else path.read_bytes();o=u16(b,2); strs=[];out=[];depth=0
    def s(idx):return '' if idx==0xffffffff else strs[idx]
    while o<len(b):
        typ=u16(b,o);size=u32(b,o+4)
        if typ==1:strs=pool(b,o)
        elif typ==0x102:
            name=s(u32(b,o+20));attrs=[]
            aoff=u16(b,o+24);asz=u16(b,o+26);num=u16(b,o+28)
            for n in range(num):
                a=o+16+aoff+n*asz;ns=s(u32(b,a));key=s(u32(b,a+4));raw=u32(b,a+8);vt=b[a+15];v=u32(b,a+16)
                if raw!=0xffffffff:val=s(raw)
                elif vt==3:val=s(v)
                elif vt==0x12:val=str(bool(v)).lower()
                elif vt in (0x10,0x11):val=str(v) if vt==0x10 else hex(v)
                elif vt==1:val='@'+hex(v)
                else:val=hex(v)
                attrs.append((('android:' if ns.endswith('/android') else '')+key,val))
            out.append('  '*depth+'<'+name+''.join(' '+k+'='+json.dumps(v,ensure_ascii=False) for k,v in attrs)+'>');depth+=1
        elif typ==0x103:
            depth-=1;out.append('  '*depth+'</'+s(u32(b,o+20))+'>')
        if not size:break
        o+=size
    return '\n'.join(out)

class Dex:
    def __init__(self,path):
        self.b=b=path if isinstance(path,(bytes,bytearray)) else path.read_bytes();self.strings=[]
        for n in range(u32(b,56)):
            p=u32(b,u32(b,60)+n*4);_,p=uleb(b,p);end=b.index(0,p)
            self.strings.append(b[p:end].decode('utf-8','replace'))
        self.types=[self.strings[u32(b,u32(b,68)+n*4)] for n in range(u32(b,64))]
        self.protos=[]
        for n in range(u32(b,72)):
            p=u32(b,76)+n*12;off=u32(b,p+8)
            args=[] if not off else [self.types[u16(b,off+4+i*2)] for i in range(u32(b,off))]
            self.protos.append('('+''.join(args)+')'+self.types[u32(b,p+4)])
        self.fields=[]
        for n in range(u32(b,80)):
            p=u32(b,84)+n*8;self.fields.append(self.types[u16(b,p)]+'->'+self.strings[u32(b,p+4)]+':'+self.types[u16(b,p+2)])
        self.methods=[]
        for n in range(u32(b,88)):
            p=u32(b,92)+n*8;self.methods.append(self.types[u16(b,p)]+'->'+self.strings[u32(b,p+4)]+self.protos[u16(b,p+2)])
        self.defined=[];self.classes=[]
        self.annotations=[]
        for n in range(u32(b,96)):
            p=u32(b,100)+n*32;name=self.types[u32(b,p)];self.classes.append(name);o=u32(b,p+24)
            ao=u32(b,p+20)
            if ao:
                nf=u32(b,ao+4);nm=u32(b,ao+8)
                for j in range(nm):
                    a=ao+16+nf*8+j*8;mi=u32(b,a);aset=u32(b,a+4)
                    for k in range(u32(b,aset)):
                        item=u32(b,aset+4+k*4);tid,_=uleb(b,item+1)
                        self.annotations.append((mi,self.types[tid]))
            if not o:continue
            sf,o=uleb(b,o);inf,o=uleb(b,o);dm,o=uleb(b,o);vm,o=uleb(b,o)
            for count in [sf,inf]:
                idx=0
                for _ in range(count):diff,o=uleb(b,o);idx+=diff;flags,o=uleb(b,o)
            for count in [dm,vm]:
                idx=0
                for _ in range(count):
                    diff,o=uleb(b,o);idx+=diff;flags,o=uleb(b,o);code,o=uleb(b,o)
                    self.defined.append((idx,flags,code))

    def disasm(self,code):
        if not code:return ['  (no code)']
        b=self.b;total=u32(b,code+12);units=list(struct.unpack_from('<'+'H'*total,b,code+16));out=[]
        opnames={0:'nop',1:'move',2:'move/from16',3:'move/16',4:'move-wide',5:'move-wide/from16',6:'move-wide/16',7:'move-object',8:'move-object/from16',9:'move-object/16',10:'move-result',11:'move-result-wide',12:'move-result-object',13:'move-exception',14:'return-void',15:'return',16:'return-wide',17:'return-object',18:'const/4',19:'const/16',20:'const',21:'const/high16',22:'const-wide/16',23:'const-wide/32',24:'const-wide',25:'const-wide/high16',26:'const-string',27:'const-string/jumbo',28:'const-class',29:'monitor-enter',30:'monitor-exit',31:'check-cast',32:'instance-of',33:'array-length',34:'new-instance',35:'new-array',36:'filled-new-array',37:'filled-new-array/range',38:'fill-array-data',39:'throw',40:'goto',41:'goto/16',42:'goto/32',43:'packed-switch',44:'sparse-switch'}
        groups=[(0x2d,['cmpl-float','cmpg-float','cmpl-double','cmpg-double','cmp-long']), (0x32,['if-eq','if-ne','if-lt','if-ge','if-gt','if-le']), (0x38,['if-eqz','if-nez','if-ltz','if-gez','if-gtz','if-lez']), (0x44,['aget','aget-wide','aget-object','aget-boolean','aget-byte','aget-char','aget-short','aput','aput-wide','aput-object','aput-boolean','aput-byte','aput-char','aput-short']), (0x52,['iget','iget-wide','iget-object','iget-boolean','iget-byte','iget-char','iget-short','iput','iput-wide','iput-object','iput-boolean','iput-byte','iput-char','iput-short']), (0x60,['sget','sget-wide','sget-object','sget-boolean','sget-byte','sget-char','sget-short','sput','sput-wide','sput-object','sput-boolean','sput-byte','sput-char','sput-short']), (0x6e,['invoke-virtual','invoke-super','invoke-direct','invoke-static','invoke-interface']), (0x74,['invoke-virtual/range','invoke-super/range','invoke-direct/range','invoke-static/range','invoke-interface/range']), (0x7b,['neg-int','not-int','neg-long','not-long','neg-float','neg-double','int-to-long','int-to-float','int-to-double','long-to-int','long-to-float','long-to-double','float-to-int','float-to-long','float-to-double','double-to-int','double-to-long','double-to-float','int-to-byte','int-to-char','int-to-short']), (0x90,['add-int','sub-int','mul-int','div-int','rem-int','and-int','or-int','xor-int','shl-int','shr-int','ushr-int','add-long','sub-long','mul-long','div-long','rem-long','and-long','or-long','xor-long','shl-long','shr-long','ushr-long','add-float','sub-float','mul-float','div-float','rem-float','add-double','sub-double','mul-double','div-double','rem-double']), (0xb0,['add-int/2addr','sub-int/2addr','mul-int/2addr','div-int/2addr','rem-int/2addr','and-int/2addr','or-int/2addr','xor-int/2addr','shl-int/2addr','shr-int/2addr','ushr-int/2addr','add-long/2addr','sub-long/2addr','mul-long/2addr','div-long/2addr','rem-long/2addr','and-long/2addr','or-long/2addr','xor-long/2addr','shl-long/2addr','shr-long/2addr','ushr-long/2addr','add-float/2addr','sub-float/2addr','mul-float/2addr','div-float/2addr','rem-float/2addr','add-double/2addr','sub-double/2addr','mul-double/2addr','div-double/2addr','rem-double/2addr']), (0xd0,['add-int/lit16','rsub-int','mul-int/lit16','div-int/lit16','rem-int/lit16','and-int/lit16','or-int/lit16','xor-int/lit16']), (0xd8,['add-int/lit8','rsub-int/lit8','mul-int/lit8','div-int/lit8','rem-int/lit8','and-int/lit8','or-int/lit8','xor-int/lit8','shl-int/lit8','shr-int/lit8','ushr-int/lit8'])]
        for start,names in groups:opnames.update({start+i:n for i,n in enumerate(names)})
        widths={i:1 for i in range(256)}
        for i in [2,5,8,19,21,22,25,26,28,31,32,34,35,41]+list(range(45,62))+list(range(68,110))+list(range(144,176))+list(range(208,227))+[254,255]:widths[i]=2
        for i in [3,6,9,20,23,27,36,37,38,42,43,44]+list(range(110,115))+list(range(116,121))+[252,253]:widths[i]=3
        widths[24]=5;widths[250]=4;widths[251]=4
        def signed(v,bits):return v-(1<<bits) if v&(1<<(bits-1)) else v
        p=0
        out.append(f'  registers={u16(b,code)} ins={u16(b,code+2)} outs={u16(b,code+4)} tries={u16(b,code+6)} units={total}')
        while p<total:
            w=units[p];op=w&255;aa=w>>8;a=aa&15;c=aa>>4;n=widths[op];name=opnames.get(op,f'op_{op:02x}');args=''
            if op==0 and w!=0:
                if w==0x100:n=4+units[p+1]*2
                elif w==0x200:n=2+units[p+1]*4
                elif w==0x300:n=4+(units[p+1]*(units[p+2]|units[p+3]<<16)+1)//2
                name={0x100:'packed-switch-payload',0x200:'sparse-switch-payload',0x300:'fill-array-data-payload'}.get(w,'unknown-payload')
                args=' '.join(f'{x:04x}' for x in units[p+1:p+n])
            elif op in [1,4,7,33] or 0x7b<=op<=0x8f or 0xb0<=op<=0xcf:args=f'v{a}, v{c}'
            elif op in [2,5,8]:args=f'v{aa}, v{units[p+1]}'
            elif op in [3,6,9]:args=f'v{units[p+1]}, v{units[p+2]}'
            elif op in [10,11,12,13,15,16,17,29,30,39]:args=f'v{aa}'
            elif op==18:args=f'v{a}, #{signed(c,4)}'
            elif op in [19,22]:args=f'v{aa}, #{signed(units[p+1],16)}'
            elif op in [20,23]:args=f'v{aa}, #{signed(units[p+1]|units[p+2]<<16,32)}'
            elif op in [21,25]:args=f'v{aa}, #{signed(units[p+1],16) << (16 if op==21 else 48)}'
            elif op==24:args=f'v{aa}, #{signed(sum(units[p+i+1]<<(16*i) for i in range(4)),64)}'
            elif op in [26,27]:
                idx=units[p+1] if op==26 else units[p+1]|units[p+2]<<16;args=f'v{aa}, '+json.dumps(self.strings[idx],ensure_ascii=False)
            elif op in [28,31,34]:args=f'v{aa}, '+self.types[units[p+1]]
            elif op in [32,35]:args=f'v{a}, v{c}, '+self.types[units[p+1]]
            elif op in [36,37] or 0x6e<=op<=0x72 or 0x74<=op<=0x78:
                idx=units[p+1];target=self.types[idx] if op in [36,37] else self.methods[idx]
                if op==37 or 0x74<=op<=0x78:regs=list(range(units[p+2],units[p+2]+aa))
                else:regs=[(units[p+2]>>(4*i))&15 for i in range(4)]+[a];regs=regs[:c]
                args='{'+', '.join('v'+str(x) for x in regs)+'}, '+target
            elif op in [38,43,44]:args=f'v{aa}, @{p+signed(units[p+1]|units[p+2]<<16,32):04x}'
            elif op==40:args=f'@{p+signed(aa,8):04x}'
            elif op==41:args=f'@{p+signed(units[p+1],16):04x}'
            elif op==42:args=f'@{p+signed(units[p+1]|units[p+2]<<16,32):04x}'
            elif 0x32<=op<=0x37:args=f'v{a}, v{c}, @{p+signed(units[p+1],16):04x}'
            elif 0x38<=op<=0x3d:args=f'v{aa}, @{p+signed(units[p+1],16):04x}'
            elif 0x52<=op<=0x5f:args=f'v{a}, v{c}, '+self.fields[units[p+1]]
            elif 0x60<=op<=0x6d:args=f'v{aa}, '+self.fields[units[p+1]]
            elif 0xd0<=op<=0xd7:args=f'v{a}, v{c}, #{signed(units[p+1],16)}'
            elif 0xd8<=op<=0xe2:args=f'v{aa}, v{units[p+1]&255}, #{signed(units[p+1]>>8,8)}'
            elif 0x2d<=op<=0x31 or 0x44<=op<=0x51 or 0x90<=op<=0xaf:args=f'v{aa}, v{units[p+1]&255}, v{units[p+1]>>8}'
            out.append(f'  {p:04x}: {name} {args}')
            p+=n
        return out
