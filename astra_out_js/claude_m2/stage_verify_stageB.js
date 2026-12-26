var out=document.getElementById("out");
var STAGE_ID="S290"; var STAGE_OK=false;
function beacon(s){try{var x=new XMLHttpRequest();x.open("GET","/b?e="+encodeURIComponent(s)+"&t="+(new Date().getTime()),false);x.send(null);return;}catch(e){} try{(new Image()).src="/b?e="+encodeURIComponent(s)+"&t="+(new Date().getTime());}catch(e){}}
function log(s){try{out.innerHTML+=s+"\n";}catch(e){} beacon(s);}
log("S290_LOADED");
try{ var x=new XMLHttpRequest(); x.open("GET","https://192.168.1.75:8466/gcmrsa?t="+(new Date().getTime()),false); x.send(null); log("S290_GCM_RSA_XHR_OK status="+x.status); }catch(e){ log("S290_GCM_RSA_XHR_ERR "+e); }
try{ var x2=new XMLHttpRequest(); x2.open("GET","https://192.168.1.75:8467/gcmecdsa?t="+(new Date().getTime()),false); x2.send(null); log("S290_GCM_ECDSA_XHR_OK status="+x2.status); }catch(e){ log("S290_GCM_ECDSA_XHR_ERR "+e); }
try{ var x3=new XMLHttpRequest(); x3.open("GET","https://192.168.1.75:8464/plain?t="+(new Date().getTime()),false); x3.send(null); log("S290_EC_RSA_XHR_OK status="+x3.status); }catch(e){ log("S290_EC_RSA_XHR_ERR "+e); }
try{ var x4=new XMLHttpRequest(); x4.open("GET","https://192.168.1.75:8465/plain?t="+(new Date().getTime()),false); x4.send(null); log("S290_EC_ECDSA_XHR_OK status="+x4.status); }catch(e){ log("S290_EC_ECDSA_XHR_ERR "+e); }
function probeImg(name,url){ try{ var im=new Image(); im.onload=function(){log(name+"_OK");}; im.onerror=function(){log(name+"_ERR");}; im.src=url; }catch(e){log(name+"_EXC "+e);} }
function probeFrame(name,url){ try{ var f=document.createElement("iframe"); f.style.width="1px"; f.style.height="1px"; f.style.border="0"; f.onload=function(){log(name+"_OK");}; f.onerror=function(){log(name+"_ERR");}; f.src=url; document.body.appendChild(f); }catch(e){log(name+"_EXC "+e);} }
var tt=(new Date().getTime());
probeImg("S290_CLOUDFLARE","https://www.cloudflare.com/favicon.ico?t="+tt);
probeImg("S290_GOOGLE","https://www.google.com/favicon.ico?t="+tt);
probeFrame("S290_EXAMPLE","https://example.com/?t="+tt);
probeFrame("S290_WIKI","https://www.wikipedia.org/?t="+tt);
probeImg("S290_GITHUB","https://github.com/favicon.ico?t="+tt);
log("S290_DONE");
function armNext(){
 var my=STAGE_ID;
 function poll(){ try{ var x=new XMLHttpRequest(); x.open("GET","/reentry?poll="+(new Date().getTime()),true); x.onreadystatechange=function(){ if(x.readyState===4){ if(x.status===200 && x.responseText.indexOf('STAGE_ID="'+my+'"')<0){ try{ setTimeout(function(){ location.replace("/reentry?next="+(new Date().getTime())); },100);}catch(e){ setTimeout(function(){location.reload();},100);} } else { setTimeout(poll,2500); } } }; x.send(null);}catch(e){ setTimeout(poll,3000);} }
 setTimeout(poll,1200);
}
