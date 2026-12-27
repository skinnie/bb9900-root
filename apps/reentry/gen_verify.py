#!/usr/bin/env python3
"""Generate the on-device verify stage (public HTTPS probes only; no local test servers)."""
import os, sys
HERE = os.path.dirname(os.path.abspath(__file__))
out = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, 'build', 'stage_verify.js')
os.makedirs(os.path.dirname(out), exist_ok=True)
js = r'''var out=document.getElementById("out");
var STAGE_ID="S290"; var STAGE_OK=false;
function beacon(s){try{var x=new XMLHttpRequest();x.open("GET","/b?e="+encodeURIComponent(s)+"&t="+(new Date().getTime()),false);x.send(null);return;}catch(e){} try{(new Image()).src="/b?e="+encodeURIComponent(s)+"&t="+(new Date().getTime());}catch(e){}}
function log(s){try{out.innerHTML+=s+"\n";}catch(e){} beacon(s);}
log("S290_LOADED");
function probeImg(name,url){ try{ var im=new Image(); im.onload=function(){log(name+"_OK");}; im.onerror=function(){log(name+"_ERR");}; im.src=url; }catch(e){log(name+"_EXC "+e);} }
function probeFrame(name,url){ try{ var f=document.createElement("iframe"); f.style.width="1px"; f.style.height="1px"; f.style.border="0"; f.onload=function(){log(name+"_OK");}; f.onerror=function(){log(name+"_ERR");}; f.src=url; document.body.appendChild(f); }catch(e){log(name+"_EXC "+e);} }
var tt=(new Date().getTime());
log("S290_ONDEVICE");
probeImg("S290_GOOGLE","https://www.google.com/favicon.ico?t="+tt);
probeImg("S290_GITHUB","https://github.com/favicon.ico?t="+tt);
probeImg("S290_CLOUDFLARE","https://www.cloudflare.com/favicon.ico?t="+tt);
probeFrame("S290_EXAMPLE","https://example.com/?t="+tt);
probeFrame("S290_WIKI","https://www.wikipedia.org/?t="+tt);
log("S290_DONE");
function armNext(){
 var my=STAGE_ID;
 function poll(){ try{ var x=new XMLHttpRequest(); x.open("GET","/reentry?poll="+(new Date().getTime()),true); x.onreadystatechange=function(){ if(x.readyState===4){ if(x.status===200 && x.responseText.indexOf('STAGE_ID="'+my+'"')<0){ try{ setTimeout(function(){ location.replace("/reentry?next="+(new Date().getTime())); },100);}catch(e){ location.reload(); } } else { setTimeout(poll,2500); } } }; x.send(null);}catch(e){ setTimeout(poll,3000);} }
 setTimeout(poll,1200);
}
armNext();
'''
open(out, 'w').write(js)
print('wrote', out, len(js))
