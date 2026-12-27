// 1098 stage verify profile skeleton (adapted from 342 stage_verify.js)
// Expected on M1-only profile: CBC ECDHE-RSA/ECDSA + local CBC suites pass; GCM probes fail (markers observed).
// After M2 GCM port: all six local probes pass (GCM 8468/8469 + CBC 8464/8465 + 8446/8447 where applicable).
// Replace @@HOST@@ with host IP (192.168.1.75 now) if using a PC-hosted test server kit.
var out=document.getElementById("out");
var STAGE_ID="S290_1098"; var STAGE_OK=false;
var HOST="@@HOST@@";
function beacon(s){try{var x=new XMLHttpRequest();x.open("GET","/b?e="+encodeURIComponent(s)+"&t="+(new Date().getTime()),false);x.send(null);return;}catch(e){} try{(new Image()).src="/b?e="+encodeURIComponent(s)+"&t="+(new Date().getTime());}catch(e){}}
function log(s){try{out.innerHTML+=s+"\n";}catch(e){} beacon(s);}
log("S290_1098_LOADED");
function xhr(name,url){ try{ var x=new XMLHttpRequest(); x.open("GET",url,false); x.send(null); log(name+"_OK status="+x.status); }catch(e){ log(name+"_ERR "+e); } }
// M1 (CBC): ECDHE-RSA/ECDSA AES128-CBC-SHA256 test servers
xhr("S290_1098_EC_RSA","https://"+HOST+":8464/plain?t="+(new Date().getTime()));
xhr("S290_1098_EC_ECDSA","https://"+HOST+":8465/plain?t="+(new Date().getTime()));
xhr("S290_1098_CBC_RSA","https://"+HOST+":8446/plain?t="+(new Date().getTime()));
xhr("S290_1098_CBC_ECDSA","https://"+HOST+":8447/plain?t="+(new Date().getTime()));
// M2 (GCM) probes: expect ERR before M2 stage, OK after
xhr("S290_1098_GCM_RSA","https://"+HOST+":8468/gcmrsa?t="+(new Date().getTime()));
xhr("S290_1098_GCM_ECDSA","https://"+HOST+":8469/gcmecdsa?t="+(new Date().getTime()));
function probeImg(name,url){ try{ var im=new Image(); im.onload=function(){log(name+"_OK");}; im.onerror=function(){log(name+"_ERR");}; im.src=url; }catch(e){log(name+"_EXC "+e);} }
function probeFrame(name,url){ try{ var f=document.createElement("iframe"); f.style.width="1px"; f.style.height="1px"; f.style.border="0"; f.onload=function(){log(name+"_OK");}; f.onerror=function(){log(name+"_ERR");}; f.src=url; document.body.appendChild(f); }catch(e){log(name+"_EXC "+e);} }
var tt=(new Date().getTime());
probeImg("S290_1098_GOOGLE","https://www.google.com/favicon.ico?t="+tt);
probeImg("S290_1098_GITHUB","https://github.com/favicon.ico?t="+tt);
probeFrame("S290_1098_EXAMPLE","https://example.com/?t="+tt);
probeFrame("S290_1098_WIKI","https://www.wikipedia.org/?t="+tt);
log("S290_1098_DONE");
function armNext(){
 var my=STAGE_ID;
 function poll(){ try{ var x=new XMLHttpRequest(); x.open("GET","/reentry?poll="+(new Date().getTime()),true); x.onreadystatechange=function(){ if(x.readyState===4){ if(x.status===200 && x.responseText.indexOf('STAGE_ID="'+my+'"')<0){ try{ setTimeout(function(){ location.replace("/reentry?next="+(new Date().getTime())); },100);}catch(e){ setTimeout(function(){location.reload();},100);} } else { setTimeout(poll,2500); } } }; x.send(null);}catch(e){ setTimeout(poll,3000);} }
 setTimeout(poll,1200);
}
