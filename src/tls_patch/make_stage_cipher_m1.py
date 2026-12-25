#!/usr/bin/env python3
import sys,re,struct
sys.path.insert(0,'/tmp/opencode')
from m1_assemble import ext_writer,ske_ec_handler,cke_ec_rsa_handler,get_keyex_patch
ext=ext_writer(0x36a0,0x31a5)
ske=ske_ec_handler(0x3657)
cke0=cke_ec_rsa_handler(0x816c)
cke=cke0+bytes([0xcc]*(0x821c-0x816c-len(cke0)))
keyex=get_keyex_patch(0x70d5)
jump=bytes([0xa2,0x44,0x05])
assert len(ske)==64 and len(ext)==172 and len(cke)==176 and len(keyex)==54
# segment payloads for template JS
# Build JS block string with literals substituted; keep @@ tokens for runtime server
block = r'''          // M1 ECDHE-RSA/ECDSA staging using scanned P7/SD/D1/CH/P8 bases
          var P7B=@@P7@@, SDA=@@SD@@, D1B=@@D1@@, CHB=@@CH@@, P8B=@@P8@@, P5B=@@P5@@;
          function hxb(s){
            var a=[]; for(var hi=0;hi<s.length;hi+=2){ a.push(parseInt(s.substr(hi,2),16)); } return a;
          }
          var GP=[0xdd,0x2d,0x05,0x10,0x00,0x78,0x03,0x1b];
          for(var gi=0;gi<48;gi++){ GP.push(0xcc); }
          var CH_EXT=hxb("__EXT__");
          var CH_SKE=hxb("__SKE__");
          var P8_CKE=hxb("__CKE__");
          var P7_KEX=hxb("__KEYEX__");
          var P5_CHK_ENTRY=hxb("0ea2affc");
          var P5_CHK_BODY=hxb("3fa74f23503a39990f3f3aaf723894032c18780301a1ef2318");
          var SEGS=[
            [((CHB+0x2eb)>>>0), hxb("__JUMP__")],
            [((CHB+0x7e7)>>>0), CH_SKE],
            [((CHB+0x830)>>>0), CH_EXT],
            [((P7B+0x4)>>>0), [0x3c,0x00,0xda,0x00]],
            [((P7B+0x1bf)>>>0), [0x3c,0x00,0x2a,0x00]],
            [((P7B+0x1eb)>>>0), [0x41,0x24,0x20,0xde,0x59,0x41,0x28,0xbc,0x15,0xde,0x55,0x41,0x1b]],
            [((P7B+0x5ad)>>>0), GP],
            [((P7B+0x264)>>>0), [0x17]],
            [((P7B+0x265)>>>0), P7_KEX],
            [((P7B+0x24)>>>0), [0xbc,0x00]],
            [((P7B+0x1df)>>>0), [0x0c,0x00]],
            [((P8B+0x99b)>>>0), [0x8c]],
            [((P8B+0x2fb)>>>0), [0x03]],
            [((P8B+0x2fc)>>>0), P8_CKE],
            [((SDA+0x08)>>>0), hxb("27c0000023c000003c0000002f000000")],
            [((D1B+0xaac)>>>0), hxb("060024d85348413235360000070024d84543323536523100")],
            [((P5B+0x2c0)>>>0), [0x0e,0x1f]],
            [((P5B+0x61f)>>>0), P5_CHK_ENTRY],
            [((P5B+0x2d0)>>>0), P5_CHK_BODY]
          ];
          // Build payload table + bytes at DBUF+0x14400 for kernel stub byte-copy loop
          var PT=((DBUF+0xE000)>>>0);
          var pb=[];
          function pb32(v){ v=v>>>0; pb.push(v&0xff,(v>>>8)&0xff,(v>>>16)&0xff,(v>>>24)&0xff); }
          var cur=12*(SEGS.length+1);
          for(var si=0;si<SEGS.length;si++){
            var sdest=SEGS[si][0]>>>0, sarr=SEGS[si][1], slen=sarr.length;
            pb32(sdest); pb32((PT+cur)>>>0); pb32(slen);
            // append payload later after table: store placeholder structure
            SEGS[si].push(cur); cur+=slen;
          }
          pb32(0); pb32(0); pb32(0);
          for(var si=0;si<SEGS.length;si++){
            var sarr=SEGS[si][1];
            for(var sj=0;sj<sarr.length;sj++){ pb.push(sarr[sj]&0xff); }
          }
          while(pb.length&7){ pb.push(0); }
          for(var po=0;po<pb.length;po+=8){
            var lo=((pb[po]|(pb[po+1]<<8)|(pb[po+2]<<16)|(pb[po+3]<<24))>>>0);
            var hi=((pb[po+4]|(pb[po+5]<<8)|(pb[po+6]<<16)|(pb[po+7]<<24))>>>0);
            writeDB((PT+po)>>>0,lo,hi);
          }
          var SECS=[@@D_P7@@,@@D_SD@@,@@D_D1@@,@@D_CH@@,@@D_P8@@,@@D_P5@@];
          var USEC=[];
          for(var si=0;si<SECS.length;si++){
            var seen=false;
            for(var sj=0;sj<USEC.length;sj++){ if(USEC[sj]===SECS[si]) seen=true; }
            if(!seen) USEC.push(SECS[si]);
          }
          function readDesc(idx4,outSlot){
            descAddrToR5(idx4);
            scLdr(6,5,0);
            scStr(6,11,outSlot);
          }
          for(var si=0;si<USEC.length;si++){ readDesc(USEC[si],0x80+si*8); }
          for(var si=0;si<USEC.length;si++){
            scLdr(6,11,0x80+si*8); scAndImm(7,6,3); scCmpImm(7,2); addAbortBranch(0x1A000000);
          }
          for(var si=0;si<USEC.length;si++){ setSectionWritable(USEC[si],0x80+si*8); }
          emitTlbFlush();
          function checkByte(addr,val){
            scReg(4,addr); scLdrb(0,4,0);
            scReg(6,val);
            scEmit(0xE1500000 | 6);
            addAbortBranch(0x1A000000);
          }
          function checkWord(addr,val){
            scReg(4,addr); scLdr(0,4,0);
            scReg(6,val);
            scEmit(0xE1500000 | 6);
            addAbortBranch(0x1A000000);
          }
          checkWord(P7B+0x134,0x0200b600);
          checkByte(SDA,0x1a);
          // Copy payload segments byte-by-byte from table at PT
          scReg(4,PT);
          var tloop=sc.length;
          scEmit(0xE4940004); // ldr r0,[r4],#4 dest
          scEmit(0xE4941004); // ldr r1,[r4],#4 src
          scEmit(0xE4942004); // ldr r2,[r4],#4 len
          scEmit(0xE3520000); // cmp r2,#0
          var beqDone=sc.length; scEmit(0x0A000000);
          var bloop=sc.length;
          scEmit(0xE4D13001); // ldrb r3,[r1],#1
          scEmit(0xE4C03001); // strb r3,[r0],#1
          scEmit(0xE2522001); // subs r2,r2,#1
          var bbne=sc.length; scEmit(0x1A000000);
          var bnext=sc.length; scEmit(0xEA000000);
          var doneCopy=sc.length;
          scBranch(beqDone,doneCopy,0x0A000000);
          scBranch(bbne,bloop,0x1A000000);
          scBranch(bnext,tloop,0xEA000000);
          // Clean dcache lines covering every destination segment
          scReg(4,PT);
          var ctbl=sc.length;
          scEmit(0xE4940004); // ldr r0,[r4],#4 dest
          scEmit(0xE4941004); // ldr r1,[r4],#4 src
          scEmit(0xE4942004); // ldr r2,[r4],#4 len
          scEmit(0xE3520000); // cmp r2,#0
          var beqCDone=sc.length; scEmit(0x0A000000);
          scEmit(0xE3C0501F); // bic r5,r0,#31
          scEmit(0xE0806002); // add r6,r0,r2
          var cline=sc.length;
          scEmit(0xEE075F3E); // mcr p15,0,r5,c7,c14,1 (clean dcache line)
          scEmit(0xE2855020); // add r5,r5,#32
          scEmit(0xE1550006); // cmp r5,r6
          var bclt=sc.length; scEmit(0xBA000000);
          var cnext=sc.length; scEmit(0xEA000000);
          var cdone=sc.length;
          scBranch(beqCDone,cdone,0x0A000000);
          scBranch(bclt,cline,0xBA000000);
          scBranch(cnext,ctbl,0xEA000000);
          scEmit(0xF57FF04F);
          scEmit(0xEE070F15);
          scEmit(0xF57FF04F);
          scEmit(0xF57FF06F);
          for(var si=0;si<USEC.length;si++){ restoreSection(USEC[si],0x80+si*8); }
          emitTlbFlush();
          checkByte(CHB+0x2eb,0xa2);
          checkByte(P7B+0x265,0xdd);
          checkByte(P7B+0x5ad,0xdd);
          checkByte(P8B+0x2fc,0x0e);
          checkByte(P8B+0x99b,0x8c);
          checkByte(SDA+0x08,0x27);
          checkByte(SDA+0x0b,0x00);
          checkByte(D1B+0xaac,0x06);
          checkByte(P5B+0x2c0,0x0e);
          checkByte(P5B+0x61f,0x0e);
          checkByte(P5B+0x2d0,0x3f);
          scReg(0,0x600d0001); scStr(0,11,0x70);
          var bDone=sc.length; scEmit(0xEA000000);
          var abortLbl=sc.length;
          scReg(0,0xdeadbeef); scStr(0,11,0x70);
          var endLbl=sc.length;
          scBranch(bDone,endLbl,0xEA000000);
          for(var ai=0;ai<aborts.length;ai++){
            scBranch(aborts[ai][0],abortLbl,aborts[ai][1]);
          }
          scReg(0,0x5343414e); scStr(0,11,0);
          scMovs(0,0); scEmit(0xE8BD8FF0);
          if(sc.length&1) scEmit(0xE1A00000);
          if(sc.length>360){ throw new Error("S292 stub too big instructions="+sc.length+" bytes="+(sc.length*4)); }
          for(var wi=0; wi<sc.length; wi+=2){ writeDB((STUB+wi*4)>>>0,sc[wi],sc[wi+1]); }
          log("S292_STUB instructions="+sc.length+" bytes="+(sc.length*4));
'''
block=block.replace('__EXT__',ext.hex()).replace('__SKE__',ske.hex()).replace('__CKE__',cke.hex()).replace('__KEYEX__',keyex.hex()).replace('__JUMP__',jump.hex())
# Now patch template
fn='/tmp/opencode/web/templates/stage_cipher.js'
s=open(fn).read()
start=s.index('          // M1 ECDHE-RSA/ECDSA staging using scanned P7/SD/D1/CH/P8 bases')
end_marker='          log("S292_STUB instructions="+sc.length+" bytes="+(sc.length*4));\n'
end=s.index(end_marker,start)+len(end_marker)
s2=s[:start]+block+s[end:]
open('/tmp/opencode/stage_cipher_m1.js','w').write(s2)
print('wrote m1 template len',len(s2),'ext',len(ext),'ske',len(ske),'cke',len(cke),'keyex',len(keyex))
