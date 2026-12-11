// سرور اتاق صوتی مدیرمحور (نسخه سخت‌سازی‌شده). جزئیات در README.md
// اصل: «عدم وجود قابلیت». پروتکل عضو فقط join/self/صدا دارد؛ چت، لیست، پروفایل و... در سرور اصلاً پیاده نشده‌اند.
const http=require('http'),fs=require('fs'),path=require('path'),crypto=require('crypto');
const {WebSocketServer}=require('ws');
const E=process.env,PORT=+E.PORT||3000,MAX=+E.MAX_MEMBERS||30,SESSION_MIN=+E.SESSION_MINUTES||60,
  TOKEN_MIN=+E.TOKEN_MINUTES||120,EMPTY_MIN=+E.EMPTY_ROOM_MINUTES||15,DEV=E.INSECURE_DEV==='1';
if(!E.ADMIN_PASSWORD||E.ADMIN_PASSWORD.length<12){console.error('ADMIN_PASSWORD را تنظیم کنید (حداقل ۱۲ کاراکتر).');process.exit(1)}
const sha=s=>crypto.createHash('sha256').update(s).digest(),PWH=sha(E.ADMIN_PASSWORD),rb=n=>crypto.randomBytes(n).toString('base64url');
const SALT=rb(16),sessions=new Map(),tokens=new Map(),rooms=new Map(),hits=new Map();
// شناسه‌ی نرخ‌سنجی: هش نمکی IP فقط در RAM؛ IP خام هرگز ذخیره یا لاگ نمی‌شود (پشت یک پراکسی: آخرین مقدار X-Forwarded-For)
const ipk=q=>sha(SALT+(String(q.headers['x-forwarded-for']||'').split(',').pop().trim()||q.socket.remoteAddress)).toString('base64url').slice(0,12);
function limited(k,max,ms){const n=Date.now(),a=(hits.get(k)||[]).filter(t=>n-t<ms);a.push(n);hits.set(k,a);return a.length>max}
const cookie=q=>(/(?:^|; )sid=([\w-]+)/.exec(q.headers.cookie||'')||[])[1];
const authed=q=>(sessions.get(cookie(q))||0)>Date.now();
const sameOrigin=q=>{const o=q.headers.origin;try{return !o||new URL(o).host===q.headers.host}catch{return false}};
const send=(r,c)=>{r.writeHead(c,{'cache-control':'no-store'});r.end()};
const LOGIN='<!DOCTYPE html><html lang="fa" dir="rtl"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>ورود مدیر</title><style>body{font:16px Tahoma,sans-serif;background:#eef1f4;padding:24px}main{max-width:360px;margin:auto}input,button{font:inherit;width:100%;padding:8px;margin:6px 0}</style></head><body><main><h1>ورود مدیر</h1><input id="p" type="password" placeholder="رمز" autocomplete="current-password"><button id="b">ورود</button><p id="e"></p></main><script>const g=i=>document.getElementById(i);g("b").onclick=async()=>{const r=await fetch("/admin/login",{method:"POST",headers:{"content-type":"application/json"},body:JSON.stringify({password:g("p").value})});if(r.status==204)location.reload();else g("e").textContent=r.status==429?"تلاش‌های زیاد؛ بعداً دوباره امتحان کنید":"رمز نادرست"};</script></body></html>';
function login(q,r){
  if(!sameOrigin(q)||limited('L'+ipk(q),5,600000))return send(r,429);
  let b='';q.on('data',d=>{b+=d;if(b.length>512)q.destroy()});
  q.on('end',()=>{let p='';try{p=String(JSON.parse(b).password||'')}catch{}
    if(!crypto.timingSafeEqual(sha(p),PWH))return send(r,401);
    const sid=rb(24);sessions.set(sid,Date.now()+SESSION_MIN*60000);
    r.writeHead(204,{'cache-control':'no-store','set-cookie':'sid='+sid+'; HttpOnly;'+(DEV?'':' Secure;')+' SameSite=Strict; Path=/; Max-Age='+SESSION_MIN*60});r.end()});
}
const srv=http.createServer((q,r)=>{
  const u=q.url.split('?')[0];
  if(u==='/admin/login'&&q.method==='POST')return login(q,r);
  const f=u==='/'?'member.html':u==='/admin'?(authed(q)?'admin.html':''):null;
  if(f===null||q.method!=='GET')return send(r,404);
  const n=rb(12),https=q.headers['x-forwarded-proto']==='https',ws=(https?'wss:':'ws:')+'//'+q.headers.host;
  const body=(f?fs.readFileSync(path.join(__dirname,f),'utf8'):LOGIN).replace(/<(script|style)>/g,'<$1 nonce="'+n+'">');
  r.writeHead(200,{'content-type':'text/html; charset=utf-8','cache-control':'no-store','referrer-policy':'no-referrer','x-content-type-options':'nosniff',
    'x-frame-options':'DENY','strict-transport-security':'max-age=31536000',
    'content-security-policy':"default-src 'none'; script-src 'nonce-"+n+"'; style-src 'nonce-"+n+"'; connect-src 'self' "+ws+"; frame-ancestors 'none'; base-uri 'none'; form-action 'self'"});
  r.end(body);
});
const J=(w,o)=>{if(w&&w.readyState===1)w.send(JSON.stringify(o))};
const nameOk=s=>{s=String(s||'').normalize('NFKC').trim();return /^[\p{L}\p{N} _.\u200c-]{1,24}$/u.test(s)?s:null};
function closeRoom(R){rooms.delete(R.code);R.tk.forEach(t=>tokens.delete(t));R.members.forEach(m=>{J(m,{t:'end'});m.room=null;m.close()});R.members.clear();R.admin.room=null}
function kick(R,mid,notify){const t=R.members.get(mid);if(!t)return;R.members.delete(mid);t.room=null;
  if(notify)J(t,{t:'kick'});setTimeout(()=>t.close(),200);J(R.admin,{t:'m-',id:mid});if(!R.members.size)R.idle=Date.now()}
function drop(ws){const R=ws.room;if(!R)return;ws.room=null;
  if(ws.role==='a')closeRoom(R);else if(R.members.get(ws.mid)===ws){R.members.delete(ws.mid);J(R.admin,{t:'m-',id:ws.mid});if(!R.members.size)R.idle=Date.now()}}
const wss=new WebSocketServer({noServer:true,maxPayload:16384});
srv.on('upgrade',(q,s,h)=>{
  if(q.url!=='/ws'||!sameOrigin(q)||limited('C'+ipk(q),60,60000))return s.destroy();
  wss.handleUpgrade(q,s,h,ws=>{ws.ip=ipk(q);ws.sid=cookie(q);ws.isAdmin=authed(q);wss.emit('connection',ws)});
});
wss.on('connection',ws=>{
  ws.alive=true;ws.c=0;ws.on('pong',()=>ws.alive=true);
  ws.on('message',(d,bin)=>{
    const R=ws.room;
    if(bin){ // صدا: عضو→فقط مدیر (مگر mute شده)، مدیر→گیرندگان انتخاب‌شده
      if(!R||d.length>8192)return;
      if(ws.role==='m'){if(ws.muted)return;const h=Buffer.alloc(2);h.writeUInt16BE(ws.mid);if(R.admin.readyState===1)R.admin.send(Buffer.concat([h,d]),{binary:true})}
      else(R.to||[...R.members.keys()]).forEach(i=>{const m=R.members.get(i);if(m&&m.readyState===1)m.send(d,{binary:true})});
      return;
    }
    if(++ws.c>30)return ws.close();
    let m;try{m=JSON.parse(d)}catch{return}
    if(!ws.role){
      if(m.t==='create'){
        if(!ws.isAdmin||(sessions.get(ws.sid)||0)<Date.now())return J(ws,{t:'denied'});
        ws.role='a';ws.room=R0(ws);J(ws,{t:'created'});
      }else if(m.t==='join'){
        if(limited('J'+ws.ip,15,60000))return J(ws,{t:'rate'});
        const T=tokens.get(String(m.token));
        if(!T||T.exp<Date.now()||!rooms.has(T.room.code))return J(ws,{t:'invalid'}); // یک پاسخ برای همه‌ی حالت‌ها
        const Q=T.room,again=T.used&&typeof m.resume==='string'&&m.resume.length===T.rs.length&&crypto.timingSafeEqual(Buffer.from(m.resume),Buffer.from(T.rs));
        if(T.used&&!again)return J(ws,{t:'invalid'});
        if(Q.locked&&!again)return J(ws,{t:'locked'});
        let name=T.name;
        if(!T.used){name=m.name?nameOk(m.name):'مهمان-'+(1000+Math.floor(Math.random()*9000));if(!name)return J(ws,{t:'badname'})}
        const old=again&&Q.members.get(T.mid);if(old){Q.members.delete(T.mid);old.room=null;old.close()}
        if(!old&&Q.members.size>=MAX)return J(ws,{t:'full'});
        if(!T.used)T.mid=++Q.n%65535||1;
        Object.assign(T,{used:true,rs:rb(16),name,exp:Date.now()+12*36e5});Object.assign(ws,{role:'m',room:Q,mid:T.mid,tk:T,muted:!!T.muted});
        Q.members.set(T.mid,ws);
        J(ws,{t:'joined',name,resume:T.rs});J(ws,{t:'admin',v:true});if(ws.muted)J(ws,{t:'mute',v:true}); // عضو فقط وضعیت خودش و حضور مدیر را می‌گیرد
        if(!old)J(Q.admin,{t:'m+',id:T.mid,name,tid:T.id});
      }
      return;
    }
    if(!R)return;
    if(ws.role==='m'){if(m.t==='self')J(R.admin,{t:'self',id:ws.mid,v:!!m.v});return} // تنها پیام مجاز عضو
    const t=R.members.get(m.id);
    if(m.t==='newtoken'){if(R.tk.size<100){const id=++R.nt,tk=rb(16);tokens.set(tk,{room:R,id,exp:Date.now()+TOKEN_MIN*60000,used:false});R.tk.set(id,tk);J(ws,{t:'token',id,tk})}}
    else if(m.t==='revoke'){const tk=R.tk.get(m.id),T=tokens.get(tk);if(T){tokens.delete(tk);R.tk.delete(m.id);if(T.used)kick(R,T.mid,true)}}
    else if(m.t==='rename'&&t){const n=nameOk(m.name);if(n){t.tk.name=n;J(t,{t:'rename',name:n})}}
    else if(m.t==='mute'&&t){t.muted=t.tk.muted=!!m.v;J(t,{t:'mute',v:t.muted})}
    else if(m.t==='kick'&&t){tokens.delete(R.tk.get(t.tk.id));R.tk.delete(t.tk.id);kick(R,m.id,true)}
    else if(m.t==='lock')R.locked=!!m.v;
    else if(m.t==='to'&&Array.isArray(m.ids))R.to=m.ids.map(Number);
    else if(m.t==='end'){sessions.delete(ws.sid);closeRoom(R)}
  });
  ws.on('close',()=>drop(ws));
});
const R0=ws=>{const R={code:rb(6),admin:ws,members:new Map(),locked:false,to:null,n:0,tk:new Map(),nt:0,idle:Date.now()};rooms.set(R.code,R);return R};
setInterval(()=>wss.clients.forEach(w=>{w.c=0})  ,1000);
setInterval(()=>{const n=Date.now();
  wss.clients.forEach(w=>{if(!w.alive)return w.terminate();w.alive=false;w.ping()});
  rooms.forEach(R=>{if(!R.members.size&&n-R.idle>EMPTY_MIN*60000)closeRoom(R),R.admin.close()}); // اتاق خالی بسته می‌شود؛ اتاق بدون مدیر همان لحظه بسته می‌شود
  tokens.forEach((T,k)=>{if(T.exp<n&&!T.used)tokens.delete(k)});sessions.forEach((e,k)=>{if(e<n)sessions.delete(k)});
  hits.forEach((a,k)=>{if(!a.length||n-a[a.length-1]>600000)hits.delete(k)})},30000);
srv.listen(PORT,()=>console.log('اجرا شد روی پورت '+PORT));
