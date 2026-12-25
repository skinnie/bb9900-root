const fs=require('fs');
const bases={P2:0x456d0000,P5:0x456cf000,P6:0x4578b000,P8:0x456cc000,D1:0x43806000,D6:0x43a6c000,CH:0x456a9000,VSC:0x456a8f45,P7:0x456d3000,SD:0x43804864};
function dOff(b){return (((b>>>20)&0xfff)*4)>>>0;}
globalThis.encMovW=function(rd,imm,top){var base=top?0xE3400000:0xE3000000; return (base + (((imm>>>12)&0xf)*65536) + ((rd&0xf)*4096) + (imm&0xfff))>>>0;};
function toks(b){const t={}; const h=x=>'0x'+(x>>>0).toString(16);
 t['@@P2@@']=h(b.P2);t['@@P5@@']=h(b.P5);t['@@P6@@']=h(b.P6);t['@@P8@@']=h(b.P8);t['@@D1@@']=h(b.D1);t['@@D6@@']=h(b.D6);t['@@CH@@']=h(b.CH);t['@@VSC@@']=h(b.VSC);t['@@P7@@']=h(b.P7);t['@@SD@@']=h(b.SD);
 t['@@P8_100@@']=h(b.P8+0x100);t['@@P8_9CA@@']=h(b.P8+0x9ca);t['@@D1_300@@']=h(b.D1+0x300);t['@@D1_AA1@@']=h(b.D1+0xaa1);t['@@D6_100@@']=h(b.D6+0x100);
 t['@@ENC@@']=h(b.P6+0x537);t['@@DEC@@']=h(b.P2+0x1ef);
 for(const o of [0x500,0x520,0x540,0x560,0x580]) t['@@P6_'+o.toString(16).toUpperCase()+'@@']=h(b.P6+o);
 t['@@P6_500@@']=h(b.P6+0x500);t['@@P6_520@@']=h(b.P6+0x520);t['@@P6_540@@']=h(b.P6+0x540);t['@@P6_560@@']=h(b.P6+0x560);t['@@P6_580@@']=h(b.P6+0x580);
 t['@@P2_1E0@@']=h(b.P2+0x1e0);t['@@P2_200@@']=h(b.P2+0x200);t['@@P2_220@@']=h(b.P2+0x220);t['@@P2_240@@']=h(b.P2+0x240);t['@@P2_260@@']=h(b.P2+0x260);
 for(const [k,l] of [['D_P8','P8'],['D_P5','P5'],['D_P2','P2'],['D_P6','P6'],['D_D1','D1'],['D_D6','D6'],['D_CH','CH'],['D_P7','P7'],['D_SD','SD']]) t['@@'+k+'@@']=h(dOff(b[l]));
 t['@@CH_1C2@@']=h(b.CH+0x1c2);t['@@CH_1C3@@']=h(b.CH+0x1c3);t['@@CH_2EB@@']=h(b.CH+0x2eb);t['@@CH_2EC@@']=h(b.CH+0x2ec);t['@@CH_2E0@@']=h(b.CH+0x2e0);
 t['@@CH_300@@']=h(b.CH+0x300);t['@@CH_320@@']=h(b.CH+0x320);t['@@CH_340@@']=h(b.CH+0x340);t['@@CH_346@@']=h(b.CH+0x346);t['@@CH_347@@']=h(b.CH+0x347);
 t['@@VSC1@@']=h(b.VSC+1);t['@@VSC_LINE@@']=h(b.VSC&~0x1f);
 return t;}
function build(file, tag, logpat){
 let src=fs.readFileSync('templates/'+file,'utf8');
 const T=toks(bases);
 for(const k of Object.keys(T).sort((a,b)=>b.length-a.length)) src=src.split(k).join(T[k]);
 const s=src.indexOf('          var OUT=((DBUF+0x10000)>>>0);');
 const e=src.indexOf('          log("'+logpat+'_STUB');
 if(s<0||e<0) throw new Error('slice '+file+' '+s+' '+e);
 let body=src.slice(s,e);
 const arrs=src.split('\n').filter(l=>/^\s*var (ENC|DEC|SNI|SIG)=\[/.test(l)).join('\n');
 body=arrs+'\n'+body;
 body += '\n; globalThis.__sc=sc; return sc;';
 const fn=new Function('DBUF','STUB','writeDB','log', body);
 const sc=fn(0,0,function(){},function(){});
 fs.writeFileSync('/tmp/opencode/web/sc_'+tag+'.json', JSON.stringify(sc));
 console.log(tag,'len',sc.length,'bytes',sc.length*4);
 return sc;
}
const mega=build('stage_mega.js','mega','S293');
const base=build('stage_baseline.js','base','S287');
const enc=build('stage_encdec.js','enc','S288');
const sni=build('stage_snitrust.js','sni','S289');
const cip=build('stage_cipher.js','cip','S292');
// compare: merged should contain each original's body instructions, with branches fixed at epilogue
// check shared prologue equality up to first body start marker? find offsets by checking base prologue instr sequence length.
// Just print first 10 instructions of each
const hx=w=>'0x'+(w>>>0).toString(16).padStart(8,'0');
console.log('base[0..6]',base.slice(0,6).map(hx).join(' '));
console.log('mega[0..6]',mega.slice(0,6).map(hx).join(' '));
// find divergence of mega from base prologue
let i=0; while(i<base.length && mega[i]===base[i]) i++;
console.log('first divergence mega vs base at idx',i,'mega',hx(mega[i]),'base',hx(base[i]));
