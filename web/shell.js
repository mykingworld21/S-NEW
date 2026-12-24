"use strict";
var PUBLIC_KEY="MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEcMsxByItwJu3X4B9mZxKst4dKx6i+RjucgD9UUOW4sIprCZmufBV4JmeGzzJlVKQoq1zN489dqAmolcUqo4LGg==";
/* Browser counterpart of the Android shell: downloads, checks, decrypts, and shows the same layout file. */
(function(){
var $=function(i){return document.getElementById(i)},P="scml:",VERSION=1,subtle=window.crypto&&crypto.subtle;
var enc=new TextEncoder(),dec=new TextDecoder();
var current=null,key=null,plain="",frame=null,ready=false,S={state:"checking",message:"",lastCheck:0},checking=null;

function b64(s){var t=atob(s),a=new Uint8Array(t.length),i;for(i=0;i<a.length;i++)a[i]=t.charCodeAt(i);return a}
function hex(buf){return Array.from(new Uint8Array(buf)).map(function(x){return ("0"+x.toString(16)).slice(-2)}).join("")}
function Rejected(m){this.message=m}
function get(k){try{return localStorage.getItem(P+k)}catch(e){return null}}
function put(k,v){try{localStorage.setItem(P+k,v);return true}catch(e){return false}}

// The signature arrives in the format Android uses (DER); browsers want the two numbers side by side.
function rawSignature(der){
  var out=new Uint8Array(64),p=2,n,i,part;
  for(i=0;i<2;i++){
    if(der[p]!==2)throw new Rejected("signature does not match");
    n=der[p+1];part=der.slice(p+2,p+2+n);while(part.length>32&&part[0]===0)part=part.slice(1);
    if(part.length>32)throw new Rejected("signature does not match");
    out.set(part,32*(i+1)-part.length);p+=2+n;
  }
  return out;
}
async function readManifest(text){
  var o,payload,sig;
  try{o=JSON.parse(text);payload=b64(o.payload);sig=rawSignature(b64(o.sig))}catch(e){throw new Rejected("version file is damaged")}
  var k=await subtle.importKey("spki",b64(PUBLIC_KEY),{name:"ECDSA",namedCurve:"P-256"},false,["verify"]);
  if(!await subtle.verify({name:"ECDSA",hash:"SHA-256"},k,sig,payload))throw new Rejected("signature does not match");
  return JSON.parse(dec.decode(payload));
}
async function checkFile(text,want,name){
  var b=enc.encode(text);
  if(b.length!==want.size)throw new Rejected(name+" is incomplete");
  if(hex(await subtle.digest("SHA-256",b))!==want.sha256)throw new Rejected(name+" was altered");
}
async function checked(e){
  var m=await readManifest(e.manifest);
  await checkFile(e.data,m.data,"data");await checkFile(e.layout,m.layout,"layout");
  return {info:m,manifest:e.manifest,data:e.data,layout:e.layout};
}
async function saved(){
  try{var e=JSON.parse(get("copy"));return e?await checked(e):null}catch(x){return null}
}
async function download(path){
  var r;
  try{r=await fetch("../"+path,{cache:"no-store",credentials:"omit"})}catch(e){throw new Error("offline")}
  if(!r.ok)throw new Rejected("the server answered with error "+r.status);
  try{return await r.text()}catch(e){throw new Error("offline")}
}
/* Returns the newer version, or null when this browser already has the latest. */
async function update(){
  var manifest=await download("manifest.json?t="+Date.now()),m=await readManifest(manifest);
  if(current&&m.seq<current.info.seq)throw new Rejected("the server offered an older version");
  if(current&&m.seq===current.info.seq)return null;
  var parts=await Promise.all([download("data.json?v="+m.data.sha256.slice(0,16)),download("index.html?v="+m.layout.sha256.slice(0,16))]);
  var v=await checked({manifest:manifest,data:parts[0],layout:parts[1]});
  put("copy",JSON.stringify({manifest:v.manifest,data:v.data,layout:v.layout}));
  return v;
}

// ---- unlocking ----
function aes(k,part,aad){return subtle.decrypt({name:"AES-GCM",iv:b64(part.iv),additionalData:enc.encode(aad)},k,b64(part.ct))}
async function unlock(words){
  var e=JSON.parse(current.data);
  var base=await subtle.importKey("raw",enc.encode(words.trim().toLowerCase().replace(/[\s\-]+/g," ")),"PBKDF2",false,["deriveKey"]);
  var kek=await subtle.deriveKey({name:"PBKDF2",hash:"SHA-256",salt:b64(e.kdf.salt),iterations:e.kdf.iterations},base,{name:"AES-GCM",length:256},false,["decrypt"]);
  // Imported as non-extractable: scripts can use the key on this device but cannot read it out.
  return subtle.importKey("raw",await aes(kek,e.wrap,"scml-key-v1"),"AES-GCM",false,["decrypt"]);
}
async function open(k){plain=dec.decode(await aes(k,JSON.parse(current.data),"scml-data-v1"));key=k}
function db(mode,work){
  return new Promise(function(ok,no){
    var r=indexedDB.open("scml",1);
    r.onupgradeneeded=function(){r.result.createObjectStore("k")};
    r.onerror=function(){no(r.error)};
    r.onsuccess=function(){var q=work(r.result.transaction("k",mode).objectStore("k"));q.onsuccess=function(){ok(q.result);r.result.close()};q.onerror=function(){no(q.error)}};
  });
}
var remember=function(k){return db("readwrite",function(s){return s.put(k,"key")})};
var recall=function(){return db("readonly",function(s){return s.get("key")}).catch(function(){return null})};
var forget=function(){return db("readwrite",function(s){return s.delete("key")}).catch(function(){})};

// ---- what the layout file may ask for; the same names as on Android ----
var memory={};
window.ScmlShell={
  data:function(){return plain},
  status:function(){return JSON.stringify(Object.assign({updatedOn:current.info.updated_on,seq:current.info.seq,shell:VERSION,shellName:"web "+VERSION},S))},
  ready:function(){ready=true},
  refresh:function(){check()},
  getPref:function(k){var v=get("p:"+k);return v==null?(memory[k]||""):v},
  setPref:function(k,v){memory[k]=v;put("p:"+k,v);if(k==="view")followScreens(v)},
  lock:function(){forget().then(function(){key=null;plain="";ask("")})},
  share:function(t){if(navigator.share)navigator.share({text:t}).catch(function(){})}
};
function show(){
  $("lock").hidden=true;
  if(frame)frame.remove();
  ready=false;frame=document.createElement("iframe");frame.title="SCML Analytics";
  frame.srcdoc=current.layout.replace("<head>",'<head><base target="_blank"><meta name="referrer" content="no-referrer"><script>window.Shell=parent.ScmlShell<\/script>');
  document.body.appendChild(frame);
  var f=frame;
  setTimeout(function(){if(frame===f&&!ready){f.remove();frame=null;ask("The screens did not start in this browser. Please update the browser, or try another one.")}},20000);
}
function ask(note){
  if(frame){frame.remove();frame=null}
  $("lock").hidden=false;$("pass").value="";$("note").textContent=note;$("go").disabled=false;$("pass").focus();
}
$("show").addEventListener("change",function(){$("pass").type=this.checked?"text":"password"});
$("lock").addEventListener("submit",async function(ev){
  ev.preventDefault();
  if(!$("pass").value.trim()){$("note").textContent="Please type the passphrase first.";return}
  $("go").disabled=true;$("note").textContent="Opening.";
  try{
    if(!current)await check();             // first visit: wait for the download already under way
    if(!current)throw S.state==="offline"?new Error("offline"):new Rejected(S.why||"unknown");
    var k=await unlock($("pass").value);await open(k);
    if($("keep").checked)await remember(k).catch(function(){});else await forget();
    $("pass").value="";show();
  }catch(e){
    $("go").disabled=false;
    $("note").textContent=e instanceof Rejected?"The download failed its safety check ("+e.message+"). Please try again later."
      :e.message==="offline"?"No connection. Connect to the internet the first time you use this browser."
      :e.name==="OperationError"?"That passphrase is not right. Check the spelling and the spaces between words."
      :"Could not open the data in this browser ("+e.name+").";
  }
});

// ---- checking for a new version ----
function tell(state,message){
  S.state=state;S.message=message;
  try{if(frame&&ready&&frame.contentWindow.onShellStatus)frame.contentWindow.onShellStatus()}catch(e){}
}
function check(){
  if(!checking)checking=runCheck().then(function(){checking=null},function(){checking=null});
  return checking;
}
async function runCheck(){
  tell("checking","Checking for updates");
  try{
    var v=await update();S.lastCheck=Date.now();
    if(v)current=v;
    tell("live",v?"Updated just now":"You have the latest version");
    if(v&&key){try{await open(key);show()}catch(e){await forget();key=null;ask("The passphrase has changed. Please type the new one.")}}
  }catch(e){
    if(e instanceof Rejected)S.why=e.message;
    if(e instanceof Rejected)tell("problem","The new download failed its safety check ("+e.message+"). Showing the last good copy.");
    else tell("offline","No connection. Showing the last good copy.");
  }
}

// The browser's Back button follows the screens: each deeper screen is one step in the browser's history.
var depth=1,steps=(history.state&&history.state.scml)||1,popping=false;
history.replaceState({scml:steps},"");
function followScreens(view){
  try{depth=JSON.parse(view).length||1}catch(e){return}
  if(!popping)matchHistory();
}
function matchHistory(){
  if(depth<steps){history.go(depth-steps);steps=depth}
  while(depth>steps)history.pushState({scml:++steps},"");
}
addEventListener("popstate",function(e){
  if(!e.state||!e.state.scml)return;
  steps=e.state.scml;popping=true;
  try{while(depth>steps&&frame&&ready&&frame.contentWindow.onShellBack());}catch(x){}
  popping=false;matchHistory();
});
var hiddenAt=0;
document.addEventListener("visibilitychange",function(){
  if(document.hidden)hiddenAt=Date.now();else if(current&&Date.now()-hiddenAt>30000)check();
});

(async function(){
  if(window.top!==window.self){document.body.textContent="Please open SCML Analytics in its own window.";return}
  if(!subtle||!window.indexedDB){$("lock").hidden=false;$("go").disabled=true;$("note").textContent="This browser is too old or the address is not secure (https). Please use an up-to-date browser.";return}
  if("serviceWorker" in navigator)navigator.serviceWorker.register("sw.js").catch(function(){});
  current=await saved();
  var k=current?await recall():null;
  if(k){try{await open(k);show()}catch(e){await forget();ask("The passphrase has changed. Please type the new one.")}}
  else ask("");
  await check();
  if(!current&&S.state!=="live")$("note").textContent=S.state==="offline"?"No connection. Connect to the internet the first time you use this browser.":S.message.replace(" Showing the last good copy.","");
})();
})();
